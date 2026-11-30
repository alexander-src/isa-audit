use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use isa_audit::archive::{Archive, ArchiveError, ARCHIVE_MAGIC, MAX_ARCHIVE_MEMBERS};
use isa_audit::pe::{
    is_coff64_object, parse_coff64_object, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_ar_junit_{tag}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run isa-audit binary")
}

fn write_file(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, data).expect("write test file");
    p
}

fn push_ar_member(out: &mut Vec<u8>, raw_name: &str, payload: &[u8]) {
    let mut hdr = [b' '; 60];
    let nb = raw_name.as_bytes();
    assert!(nb.len() <= 16);
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[16] = b'0';
    hdr[28] = b'0';
    hdr[34] = b'0';
    hdr[40..46].copy_from_slice(b"100644");
    let sz = payload.len().to_string();
    hdr[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
    hdr[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
}

/// Builds a relocatable ELF64 (`ET_REL`) object file with `.text` and named symbols.
fn make_reloc_elf64(e_machine: u16, text: &[u8], symbols: &[(&str, u64, u64, bool)]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for (name, _, _, _) in symbols {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]);
    for (idx, (_, off, size, is_ifunc)) in symbols.iter().enumerate() {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_offs[idx].to_le_bytes());
        let st_type = if *is_ifunc { 10u8 } else { 2u8 }; // STT_GNU_IFUNC vs STT_FUNC
        sym[4] = (1 << 4) | st_type;
        sym[6..8].copy_from_slice(&1u16.to_le_bytes());
        sym[8..16].copy_from_slice(&off.to_le_bytes());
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
    push_shdr(&mut buf, 1, 1, 0x6, 0, text_off, text.len() as u64, 0, 0);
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
    buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

/// Builds a 64-bit Windows COFF `.obj` file with one `.text` section and named symbols.
fn make_coff64_obj(machine: u16, code: &[u8], symbols: &[(&str, u32)]) -> Vec<u8> {
    let text_off: u32 = 20 + 40;
    let sym_off: u32 = text_off + code.len() as u32;
    let mut buf = vec![0u8; 20 + 40];
    buf[0..2].copy_from_slice(&machine.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[8..12].copy_from_slice(&sym_off.to_le_bytes());
    buf[12..16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
    buf[16..18].copy_from_slice(&0u16.to_le_bytes());

    buf[20..25].copy_from_slice(b".text");
    buf[20 + 16..20 + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
    buf[20 + 20..20 + 24].copy_from_slice(&text_off.to_le_bytes());
    buf[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    buf.extend_from_slice(code);

    let mut strtab: Vec<u8> = vec![0, 0, 0, 0];
    for (name, val) in symbols {
        let mut rec = [0u8; 18];
        if name.len() <= 8 {
            rec[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            rec[4..8].copy_from_slice(&off.to_le_bytes());
        }
        rec[8..12].copy_from_slice(&val.to_le_bytes());
        rec[12..14].copy_from_slice(&1i16.to_le_bytes());
        rec[16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
        buf.extend_from_slice(&rec);
    }
    let st_len = strtab.len() as u32;
    strtab[0..4].copy_from_slice(&st_len.to_le_bytes());
    buf.extend_from_slice(&strtab);
    buf
}

/// Lightweight strict XML 1.0 well-formedness check for generated JUnit documents.
fn assert_well_formed_junit_xml(xml: &str) {
    assert!(
        xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
        "missing XML declaration"
    );
    assert!(xml.contains("<testsuites "), "missing <testsuites>");
    assert!(
        xml.trim_end().ends_with("</testsuites>"),
        "missing </testsuites>"
    );
    for ch in xml.chars() {
        let cp = ch as u32;
        assert!(
            ch == '\t' || ch == '\n' || ch == '\r' || (cp >= 0x20 && cp != 0xFFFE && cp != 0xFFFF),
            "illegal XML 1.0 character U+{cp:04X}"
        );
    }
    // Verify balanced open/close tags using a minimal stack check on the body after XML decl.
    let body = xml.split_once('\n').unwrap().1;
    let mut stack: Vec<String> = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let close_gt = body[i..].find('>').expect("unclosed XML tag") + i;
            let tag_inner = &body[i + 1..close_gt];
            if let Some(closing) = tag_inner.strip_prefix('/') {
                let expected = stack.pop().expect("unexpected closing tag");
                assert_eq!(
                    expected, closing,
                    "mismatched XML tag: expected </{expected}>, found </{closing}>"
                );
            } else if !tag_inner.ends_with('/') {
                let tag_name = tag_inner
                    .split_whitespace()
                    .next()
                    .expect("empty XML tag name");
                stack.push(tag_name.to_string());
            }
            i = close_gt + 1;
        } else {
            assert_ne!(bytes[i], b'>', "unescaped '>' in XML text content");
            if bytes[i] == b'&' {
                let rest = &body[i..];
                assert!(
                    rest.starts_with("&amp;")
                        || rest.starts_with("&lt;")
                        || rest.starts_with("&gt;")
                        || rest.starts_with("&quot;")
                        || rest.starts_with("&apos;")
                        || rest.starts_with("&#"),
                    "unescaped '&' near: {}",
                    &rest[..rest.len().min(20)]
                );
            }
            i += 1;
        }
    }
    assert!(stack.is_empty(), "unclosed XML tags remaining: {stack:?}");
}

#[test]
fn archive_member_count_bound_rejects_crafted_bomb() {
    // 100,001 empty 60-byte headers (~6 MiB) must fail cleanly with TooManyMembers
    let mut bomb = Vec::with_capacity(8 + (MAX_ARCHIVE_MEMBERS + 1) * 60);
    bomb.extend_from_slice(ARCHIVE_MAGIC);
    let mut hdr = [b' '; 60];
    hdr[0..4].copy_from_slice(b"a.o/");
    hdr[48] = b'0';
    hdr[58..60].copy_from_slice(b"\x60\n");
    for _ in 0..=MAX_ARCHIVE_MEMBERS {
        bomb.extend_from_slice(&hdr);
    }
    assert_eq!(
        Archive::parse(&bomb),
        Err(ArchiveError::TooManyMembers {
            limit: MAX_ARCHIVE_MEMBERS
        })
    );
}

#[test]
fn coff64_objects_and_windows_lib_archives_scan_check_diff_and_junit() {
    let dir = temp_dir("coff_lib");

    // AMD64 COFF objects: clean baseline + FMA3 hot kernel with long symbol name
    let base_obj = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &[0x90, 0xC3], &[("base_fn", 0)]);
    let fma_obj = make_coff64_obj(
        IMAGE_FILE_MACHINE_AMD64,
        &[0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
        &[("very_long_fma_kernel_symbol", 0)],
    );
    let arm_obj = make_coff64_obj(
        IMAGE_FILE_MACHINE_ARM64,
        &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6],
        &[("arm_sve_kernel", 0)],
    );

    assert!(is_coff64_object(&base_obj));
    assert!(is_coff64_object(&arm_obj));
    let parsed_arm = parse_coff64_object(&arm_obj).expect("parse ARM64 COFF .obj");
    assert_eq!(parsed_arm.symbols.len(), 1);
    assert_eq!(parsed_arm.symbols[0].name, "arm_sve_kernel");

    // Windows short import stub (0x0000 0xFFFF) must NOT be treated as a COFF .obj
    let mut import_stub = vec![0u8; 20];
    import_stub[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(!is_coff64_object(&import_stub));

    // Build an MSVC-style `.lib` (`!<arch>\n`) archive with import stub + COFF `.obj` members
    let mut lib_before = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut lib_before, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut lib_before, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut lib_before, "import.dll/", &import_stub);
    push_ar_member(&mut lib_before, "base.obj/", &base_obj);

    let mut lib_after = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut lib_after, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut lib_after, "//", b"kernels/very_long_fma_object.obj/\n");
    push_ar_member(&mut lib_after, "import.dll/", &import_stub);
    push_ar_member(&mut lib_after, "base.obj/", &base_obj);
    push_ar_member(&mut lib_after, "/0", &fma_obj);

    let lib_before_p = write_file(&dir, "before.lib", &lib_before);
    let lib_after_p = write_file(&dir, "after.lib", &lib_after);
    let standalone_obj_p = write_file(&dir, "sub/arm_sve.obj", &arm_obj);

    // 1. Check Windows .lib archive against avx-no-fma with --format junit + --show-offsets --show-bytes
    let out = run_cli(&[
        "check",
        lib_after_p.to_str().unwrap(),
        "--target",
        "avx-no-fma",
        "--by-symbol",
        "--show-offsets",
        "--show-bytes",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&xml);
    assert!(xml.contains("tests=\"2\" failures=\"1\" errors=\"0\""));
    assert!(xml.contains("after.lib(base.obj)"));
    assert!(xml.contains("after.lib(kernels/very_long_fma_object.obj)"));
    assert!(xml.contains("very_long_fma_kernel_symbol+0x0"));
    assert!(xml.contains("[c4e271a8c2]"));

    // 2. Allow-symbol suppresses FMA3 in the COFF object member -> exit 0 and failures="0"
    let out = run_cli(&[
        "check",
        lib_after_p.to_str().unwrap(),
        "--target",
        "avx-no-fma",
        "--allow-symbol",
        "very_long_fma_*=fma3",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let pass_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&pass_xml);
    assert!(pass_xml.contains("tests=\"2\" failures=\"0\" errors=\"0\""));

    // 3. Diff two .lib archives with --by-symbol --fail-on-regression --format junit
    let out = run_cli(&[
        "diff",
        lib_before_p.to_str().unwrap(),
        lib_after_p.to_str().unwrap(),
        "--by-symbol",
        "--fail-on-regression",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let diff_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&diff_xml);
    assert!(diff_xml.contains("type=\"IsaRegression\""));
    assert!(diff_xml.contains("very_long_fma_kernel_symbol"));

    // 4. Recursive scan discovers both `.lib` and standalone ARM64 `.obj`
    let out = run_cli(&["scan", "-r", dir.to_str().unwrap(), "--format", "junit"]);
    assert_eq!(out.status.code(), Some(0));
    let batch_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&batch_xml);
    assert!(batch_xml.contains("arm_sve.obj"));
    assert!(batch_xml.contains("after.lib(base.obj)"));
    assert!(standalone_obj_p.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_arch_elf_archives_and_junit_xml_escaping_across_scan_check_and_dir_diff() {
    let dir = temp_dir("multi_arch_junit");

    // Special XML characters & control char inside ELF symbol name (NTFS-safe filename on disk!)
    let tricky_sym = "calc<x>&\"y\"'z'\x07";
    let x86_base = make_reloc_elf64(62, &[0x90, 0xC3], &[("base_x86", 0, 2, false)]);
    let x86_avx2 = make_reloc_elf64(
        62,
        &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3], // vpaddd ymm0, ymm0, ymm1; ret
        &[(tricky_sym, 0, 5, false)],
    );
    let x86_ifunc = make_reloc_elf64(
        62,
        &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
        &[("dispatch_avx2", 0, 5, true)],
    );

    // Build GNU archive for x86-64
    let mut ar_x86 = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar_x86, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut ar_x86, "//", b"sub/avx2_long_member_name.o/\n");
    push_ar_member(&mut ar_x86, "readme.txt/", b"metadata");
    push_ar_member(&mut ar_x86, "base.o/", &x86_base);
    push_ar_member(&mut ar_x86, "/0", &x86_avx2);
    push_ar_member(&mut ar_x86, "ifunc.o/", &x86_ifunc);

    // Build BSD archive for AArch64 (SVE) and RISC-V 64 (RVV 1.0)
    let arm_sve = make_reloc_elf64(
        183,
        &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6],
        &[("arm_vec", 0, 8, false)],
    );
    let mut ar_arm = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar_arm, "__.SYMDEF SORTED", &[0; 8]);
    let mut bsd_arm = b"arm64_sve_member.o\0\0".to_vec();
    bsd_arm.extend_from_slice(&arm_sve);
    push_ar_member(&mut ar_arm, "#1/20", &bsd_arm);

    let rv_vec = make_reloc_elf64(
        243,
        &[0xD7, 0x70, 0x01, 0x0D, 0x82, 0x80],
        &[("rv_vsetvli", 0, 6, false)],
    );
    let mut ar_rv = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar_rv, "rv_vec.o/", &rv_vec);

    let x86_ar_p = write_file(&dir, "libx86.a", &ar_x86);
    let arm_ar_p = write_file(&dir, "libarm.a", &ar_arm);
    let rv_ar_p = write_file(&dir, "librv.a", &ar_rv);

    // 1. x86-64 archive check with --ignore-ifunc -> ifunc.o passes, avx2 member fails with escaped symbol
    let out = run_cli(&[
        "check",
        x86_ar_p.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--ignore-ifunc",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let x86_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&x86_xml);
    assert!(x86_xml.contains("tests=\"3\" failures=\"1\" errors=\"0\""));
    assert!(x86_xml.contains("libx86.a(base.o)"));
    assert!(x86_xml.contains("libx86.a(sub/avx2_long_member_name.o)"));
    assert!(x86_xml.contains("libx86.a(ifunc.o)"));
    assert!(x86_xml.contains("calc&lt;x&gt;&amp;&quot;y&quot;&apos;z&apos;+0x0"));
    assert!(!x86_xml.contains('\x07'));

    // 2. AArch64 BSD archive check against graviton2 fails on SVE with --format junit
    let out = run_cli(&[
        "check",
        arm_ar_p.to_str().unwrap(),
        "--target",
        "graviton2",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let arm_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&arm_xml);
    assert!(arm_xml.contains("libarm.a(arm64_sve_member.o)"));
    assert!(arm_xml.contains("arm_vec+0x0"));

    // 3. RISC-V 64 archive check against rva22u64 fails on RVV 1.0, passes against rva23u64
    let out = run_cli(&[
        "check",
        rv_ar_p.to_str().unwrap(),
        "--target",
        "rva22u64",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let rv_xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&rv_xml);
    assert!(rv_xml.contains("librv.a(rv_vec.o)"));
    assert!(rv_xml.contains("rv_vsetvli+0x0"));

    let out = run_cli(&[
        "check",
        rv_ar_p.to_str().unwrap(),
        "--target",
        "rva23u64",
        "--format",
        "junit",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let rv_pass = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&rv_pass);
    assert!(rv_pass.contains("tests=\"1\" failures=\"0\" errors=\"0\""));

    // 4. Recursive directory diff with --format junit and --out
    let v1 = dir.join("v1");
    let v2 = dir.join("v2");
    write_file(&v1, "app.elf", &x86_base);
    write_file(&v2, "app.elf", &x86_avx2);
    let out_xml = dir.join("dir_diff.xml");
    let out = run_cli(&[
        "diff",
        "-r",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "--by-symbol",
        "--fail-on-regression",
        "--format",
        "junit",
        "--out",
        out_xml.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let saved = fs::read_to_string(&out_xml).expect("read saved junit xml");
    assert_well_formed_junit_xml(&saved);
    assert!(saved.contains("tests=\"1\" failures=\"1\" errors=\"0\""));
    assert!(saved.contains("name=\"app.elf\""));
    assert!(saved.contains("type=\"IsaRegression\""));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn real_cc_and_ar_static_archive_junit_roundtrip_on_linux() {
    let has_cc = Command::new("cc").arg("--version").output().is_ok();
    let has_ar = Command::new("ar").arg("--version").output().is_ok();
    if !has_cc || !has_ar {
        return;
    }

    let dir = temp_dir("real_ar_junit");
    let src_a = write_file(&dir, "a.c", b"int add_one(int x) { return x + 1; }\n");
    let src_b = write_file(&dir, "b.c", b"int mul_two(int x) { return x * 2; }\n");
    let obj_a = dir.join("a.o");
    let obj_b = dir.join("b.o");
    let lib_p = dir.join("libreal.a");

    for (src, obj) in [(&src_a, &obj_a), (&src_b, &obj_b)] {
        let st = Command::new("cc")
            .args([
                "-O2",
                "-c",
                src.to_str().unwrap(),
                "-o",
                obj.to_str().unwrap(),
            ])
            .status()
            .expect("compile object");
        if !st.success() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    }

    let st = Command::new("ar")
        .args([
            "rcs",
            lib_p.to_str().unwrap(),
            obj_a.to_str().unwrap(),
            obj_b.to_str().unwrap(),
        ])
        .status()
        .expect("create static archive");
    assert!(st.success(), "ar rcs failed");

    let out = run_cli(&[
        "scan",
        lib_p.to_str().unwrap(),
        "--by-symbol",
        "--format",
        "junit",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "scan real .a failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let xml = String::from_utf8_lossy(&out.stdout);
    assert_well_formed_junit_xml(&xml);
    assert!(xml.contains("tests=\"2\" failures=\"0\" errors=\"0\""));
    assert!(xml.contains("libreal.a(a.o)"));
    assert!(xml.contains("libreal.a(b.o)"));

    let _ = fs::remove_dir_all(&dir);
}
