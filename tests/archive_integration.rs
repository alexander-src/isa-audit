use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use isa_audit::analyzer::{audit_input, audit_path, AuditOptions};
use isa_audit::archive::{
    is_archive, is_thin_archive, read_archive_path, Archive, ArchiveError, OwnedArchive,
    ThinArchive, ARCHIVE_MAGIC, THIN_ARCHIVE_MAGIC,
};
use isa_audit::isa::IsaFeature;

fn build_minimal_elf(text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x401000;
    let mut buf = vec![0u8; 64];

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
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&1u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn push_ar_member(out: &mut Vec<u8>, raw_name: &str, payload: &[u8]) {
    let mut header = [b' '; 60];
    let name_bytes = raw_name.as_bytes();
    assert!(name_bytes.len() <= 16);
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[16..17].copy_from_slice(b"0");
    header[28..29].copy_from_slice(b"0");
    header[34..35].copy_from_slice(b"0");
    header[40..46].copy_from_slice(b"100644");
    let size_s = payload.len().to_string();
    header[48..48 + size_s.len()].copy_from_slice(size_s.as_bytes());
    header[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
}

#[test]
fn parses_gnu_archive_with_symtabs_long_names_and_odd_padding() {
    let baseline = build_minimal_elf(&[0x90, 0xc3]);
    let fma_elf = build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3]);

    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut ar, "/SYM64/", &[0; 8]);
    push_ar_member(
        &mut ar,
        "//",
        b"very_long_fma_kernel_member.o/\nanother_long_name.o/\n",
    );
    push_ar_member(&mut ar, "note.txt/", b"odd");
    push_ar_member(&mut ar, "base.o/", &baseline);
    push_ar_member(&mut ar, "/0", &fma_elf);

    assert!(is_archive(&ar));
    let parsed = Archive::parse(&ar).expect("parse GNU archive");
    assert_eq!(parsed.members.len(), 3);
    assert_eq!(parsed.members[0].name, "note.txt");
    assert_eq!(parsed.members[1].name, "base.o");
    assert_eq!(parsed.members[2].name, "very_long_fma_kernel_member.o");

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let opts = AuditOptions {
        forbidden,
        ..AuditOptions::default()
    };
    let report = audit_input("libvendor.a", &ar, &opts).expect("audit GNU archive");
    assert_eq!(
        report.members_scanned,
        vec![
            "base.o".to_string(),
            "very_long_fma_kernel_member.o".to_string()
        ]
    );
    assert!(!report.passed());
    assert_eq!(report.total_violations, 1);
    assert_eq!(
        report.findings[0].member.as_deref(),
        Some("very_long_fma_kernel_member.o")
    );
    assert_eq!(report.findings[0].feature, IsaFeature::Fma3);
}

#[test]
fn parses_bsd_archive_with_symdef_and_extended_names() {
    let avx_elf = build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]);

    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "__.SYMDEF", &[0; 8]);

    let mut symdef_sorted = b"__.SYMDEF SORTED\0\0\0\0".to_vec();
    symdef_sorted.extend_from_slice(&[0; 8]);
    push_ar_member(&mut ar, "#1/20", &symdef_sorted);

    let mut bsd_long = b"bsd_extended_avx_member.o\0\0\0".to_vec();
    let name_len = bsd_long.len();
    bsd_long.extend_from_slice(&avx_elf);
    push_ar_member(&mut ar, &format!("#1/{name_len}"), &bsd_long);

    let parsed = Archive::parse(&ar).expect("parse BSD archive");
    assert_eq!(parsed.members.len(), 1);
    assert_eq!(parsed.members[0].name, "bsd_extended_avx_member.o");

    let report = audit_input("libbsd.a", &ar, &AuditOptions::default()).expect("audit BSD archive");
    assert_eq!(report.min_profile, "avx-no-fma");
    assert_eq!(
        report.members_scanned,
        vec!["bsd_extended_avx_member.o".to_string()]
    );
}

#[test]
fn rejects_malformed_and_thin_archives_cleanly() {
    assert_eq!(Archive::parse(b"short"), Err(ArchiveError::TooSmall));
    assert_eq!(
        Archive::parse(b"NOTARCH\n"),
        Err(ArchiveError::InvalidMagic)
    );
    assert_eq!(
        Archive::parse(THIN_ARCHIVE_MAGIC),
        Err(ArchiveError::ThinArchiveUnsupported)
    );

    let empty = Archive::parse(ARCHIVE_MAGIC).expect("empty archive parses");
    assert!(empty.members.is_empty());

    let mut bad_end = Vec::from(*ARCHIVE_MAGIC);
    let mut hdr = [b' '; 60];
    hdr[0..5].copy_from_slice(b"a.o/ ");
    hdr[48..49].copy_from_slice(b"0");
    hdr[58..60].copy_from_slice(b"XX");
    bad_end.extend_from_slice(&hdr);
    assert!(matches!(
        Archive::parse(&bad_end),
        Err(ArchiveError::InvalidHeaderEnd { offset: 8 })
    ));

    let mut signed_size = Vec::from(*ARCHIVE_MAGIC);
    let mut hdr2 = [b' '; 60];
    hdr2[0..4].copy_from_slice(b"a.o/");
    hdr2[48..51].copy_from_slice(b"+10");
    hdr2[58..60].copy_from_slice(b"\x60\n");
    signed_size.extend_from_slice(&hdr2);
    assert!(matches!(
        Archive::parse(&signed_size),
        Err(ArchiveError::InvalidMemberSize { offset: 8 })
    ));

    let mut missing_strtab = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut missing_strtab, "/0", b"data");
    assert!(matches!(
        Archive::parse(&missing_strtab),
        Err(ArchiveError::InvalidExtendedName { offset: 8 })
    ));

    let mut bsd_oob = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut bsd_oob, "#1/32", b"tiny");
    assert!(matches!(
        Archive::parse(&bsd_oob),
        Err(ArchiveError::BsdNameLengthExceedsSize {
            offset: 8,
            name_len: 32,
            member_size: 4,
        })
    ));

    let mut corrupt_elf_member = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut corrupt_elf_member, "broken.o/", b"\x7fELFtruncated");
    let err = audit_input("bad.a", &corrupt_elf_member, &AuditOptions::default())
        .expect_err("corrupt ELF member must fail");
    assert!(err.contains("broken.o"));
}

#[test]
fn byte_by_byte_truncation_never_panics() {
    let elf1 = build_minimal_elf(&[0x90, 0xc3]);
    let elf2 = build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]);

    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "//", b"long_archive_member_object_file.o/\n");
    push_ar_member(&mut ar, "short.o/", &elf1);
    push_ar_member(&mut ar, "/0", &elf2);

    for cut in 0..ar.len() {
        let res = Archive::parse(&ar[..cut]);
        if cut < ARCHIVE_MAGIC.len() {
            assert!(res.is_err());
        }
    }
    assert!(Archive::parse(&ar).is_ok());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn cli_scans_checks_and_diffs_real_gcc_ar_static_libraries() {
    let has_gpp = Command::new("g++").arg("--version").output().is_ok();
    let has_ar = Command::new("ar").arg("--version").output().is_ok();
    if !has_gpp || !has_ar {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let dir = std::env::temp_dir().join(format!("isa_audit_ar_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let base_cpp = dir.join("base_unit.cpp");
    let fma_cpp = dir.join("very_long_fma_kernel_module.cpp");
    let base_o = dir.join("base_unit.o");
    let fma_o = dir.join("very_long_fma_kernel_module.o");
    let lib_base = dir.join("libbase.a");
    let lib_fma = dir.join("libwithfma.a");

    fs::write(
        &base_cpp,
        "extern \"C\" int add_vals(int a, int b) { return a + b; }\n",
    )
    .expect("write base_cpp");
    fs::write(
        &fma_cpp,
        "#include <immintrin.h>\nextern \"C\" __m256 fma_kernel(__m256 a, __m256 b, __m256 c) { return _mm256_fmadd_ps(a, b, c); }\n",
    )
    .expect("write fma_cpp");

    let s1 = Command::new("g++")
        .args([
            "-O2",
            "-c",
            base_cpp.to_str().unwrap(),
            "-o",
            base_o.to_str().unwrap(),
        ])
        .status()
        .expect("compile base_o");
    assert!(s1.success());

    let s2 = Command::new("g++")
        .args([
            "-O2",
            "-mfma",
            "-c",
            fma_cpp.to_str().unwrap(),
            "-o",
            fma_o.to_str().unwrap(),
        ])
        .status()
        .expect("compile fma_o");
    assert!(s2.success());

    let a1 = Command::new("ar")
        .args(["rcs", lib_base.to_str().unwrap(), base_o.to_str().unwrap()])
        .status()
        .expect("ar libbase.a");
    assert!(a1.success());

    let a2 = Command::new("ar")
        .args([
            "rcs",
            lib_fma.to_str().unwrap(),
            base_o.to_str().unwrap(),
            fma_o.to_str().unwrap(),
        ])
        .status()
        .expect("ar libwithfma.a");
    assert!(a2.success());

    let check_fail = Command::new(bin)
        .args([
            "check",
            lib_fma.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "text",
        ])
        .output()
        .expect("run check text");
    assert_eq!(check_fail.status.code(), Some(1));
    let txt = String::from_utf8_lossy(&check_fail.stdout);
    assert!(txt.contains("members       : 2"));
    assert!(txt.contains("very_long_fma_kernel_module.o:fma_kernel+0x"));

    let check_json = Command::new(bin)
        .args([
            "check",
            lib_fma.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "json",
        ])
        .output()
        .expect("run check json");
    assert_eq!(check_json.status.code(), Some(1));
    let jtxt = String::from_utf8_lossy(&check_json.stdout);
    assert!(jtxt.contains("\"member\": \"very_long_fma_kernel_module.o\""));
    assert!(
        jtxt.contains("\"members_scanned\": [\"base_unit.o\", \"very_long_fma_kernel_module.o\"]")
    );

    let check_sarif = Command::new(bin)
        .args([
            "check",
            lib_fma.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "sarif",
        ])
        .output()
        .expect("run check sarif");
    assert_eq!(check_sarif.status.code(), Some(1));
    let stxt = String::from_utf8_lossy(&check_sarif.stdout);
    assert!(stxt.contains("very_long_fma_kernel_module.o:.text"));

    let check_pass = Command::new(bin)
        .args(["check", lib_fma.to_str().unwrap(), "--target", "x86-64-v3"])
        .output()
        .expect("run check pass");
    assert_eq!(check_pass.status.code(), Some(0));

    let diff_reg = Command::new(bin)
        .args([
            "diff",
            lib_base.to_str().unwrap(),
            lib_fma.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("run diff on archives");
    assert_eq!(diff_reg.status.code(), Some(1));
    let dtxt = String::from_utf8_lossy(&diff_reg.stdout);
    assert!(dtxt.contains("\"regressed\": true"));
    assert!(dtxt.contains("\"fma3\""));

    let _ = fs::remove_dir_all(&dir);
}

fn push_thin_member_header(out: &mut Vec<u8>, raw_name: &str, declared_size: usize) {
    let mut header = [b' '; 60];
    let name_bytes = raw_name.as_bytes();
    assert!(name_bytes.len() <= 16);
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[16..17].copy_from_slice(b"0");
    header[28..29].copy_from_slice(b"0");
    header[34..35].copy_from_slice(b"0");
    header[40..46].copy_from_slice(b"100644");
    let size_s = declared_size.to_string();
    header[48..48 + size_s.len()].copy_from_slice(size_s.as_bytes());
    header[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&header);
}

#[test]
fn preserves_gnu_extended_nested_slash_paths_and_bsd_long_names() {
    let base_elf = build_minimal_elf(&[0x90, 0xc3]);
    let fma_elf = build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3]);

    // Test `/\n`, `\n`-only, and GNU binutils trailing-slash offset header (`/N             /`).
    let strtab = b"a/b/c.o/\nsubdir/nested/kernel_fma.o\ntrailing/slash_hdr.o/\n";
    let off_nested = b"a/b/c.o/\n".len();
    let off_trailing = off_nested + b"subdir/nested/kernel_fma.o\n".len();

    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "//", strtab);
    push_ar_member(&mut ar, "short.o/", &base_elf);
    push_ar_member(&mut ar, "/0", &base_elf);
    push_ar_member(&mut ar, &format!("/{off_nested}"), &fma_elf);
    push_ar_member(&mut ar, &format!("/{off_trailing:<14}/"), &base_elf);

    let parsed = Archive::parse(&ar).expect("parse GNU archive with nested slash paths");
    let names: Vec<&str> = parsed.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "short.o",
            "a/b/c.o",
            "subdir/nested/kernel_fma.o",
            "trailing/slash_hdr.o",
        ]
    );

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let rep = audit_input(
        "nested.a",
        &ar,
        &AuditOptions {
            forbidden,
            ..AuditOptions::default()
        },
    )
    .expect("audit nested GNU archive");
    assert!(!rep.passed());
    assert_eq!(
        rep.findings[0].member.as_deref(),
        Some("subdir/nested/kernel_fma.o")
    );

    // BSD `#1/` long path with slashes
    let mut bsd = Vec::from(*ARCHIVE_MAGIC);
    let mut bsd_entry = b"bsd/nested/long_avx_member.o\0\0\0\0".to_vec();
    let name_len = bsd_entry.len();
    bsd_entry.extend_from_slice(&base_elf);
    push_ar_member(&mut bsd, &format!("#1/{name_len}"), &bsd_entry);
    let parsed_bsd = Archive::parse(&bsd).expect("parse BSD nested path archive");
    assert_eq!(parsed_bsd.members.len(), 1);
    assert_eq!(parsed_bsd.members[0].name, "bsd/nested/long_avx_member.o");
}

#[test]
fn parses_and_audits_thin_archives_and_guards_paths_and_truncation() {
    let base_elf = build_minimal_elf(&[0x90, 0xc3]);
    let fma_elf = build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3]);

    let dir = std::env::temp_dir().join(format!("isa_audit_thin_synth_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let nested_dir = dir.join("subdir").join("nested");
    fs::create_dir_all(&nested_dir).expect("create temp dirs");

    let base_path = dir.join("base.o");
    let fma_path = nested_dir.join("fma_unit.o");
    fs::write(&base_path, &base_elf).expect("write base.o");
    fs::write(&fma_path, &fma_elf).expect("write fma_unit.o");

    // Build synthetic `!<thin>\n` with odd-sized inline `/` symtab, inline `//` strtab,
    // an inline-named member (`base.o/`), and a GNU-extended member with trailing slash (`/0             /`).
    let mut thin = Vec::from(*THIN_ARCHIVE_MAGIC);
    push_ar_member(&mut thin, "/", b"\x00\x00\x00\x00\x00"); // 5 bytes + 1-byte pad
    push_ar_member(&mut thin, "//", b"subdir/nested/fma_unit.o/\n");
    push_thin_member_header(&mut thin, "base.o/", base_elf.len());
    push_thin_member_header(&mut thin, "/0             /", fma_elf.len());

    let thin_path = dir.join("libthin.a");
    fs::write(&thin_path, &thin).expect("write libthin.a");

    assert!(is_archive(&thin));
    assert!(is_thin_archive(&thin));
    assert_eq!(
        Archive::parse(&thin),
        Err(ArchiveError::ThinArchiveUnsupported)
    );

    let header_table = ThinArchive::parse(&thin).expect("parse thin archive header table");
    assert_eq!(header_table.members.len(), 2);
    assert_eq!(header_table.members[0].name, "base.o");
    assert_eq!(header_table.members[0].declared_size, base_elf.len());
    assert_eq!(header_table.members[1].name, "subdir/nested/fma_unit.o");
    assert_eq!(header_table.members[1].declared_size, fma_elf.len());

    let owned = read_archive_path(&thin_path).expect("read thin archive from path");
    assert_eq!(owned.members.len(), 2);
    assert_eq!(owned.members[0].data, base_elf);
    assert_eq!(owned.members[1].data, fma_elf);

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let rep = audit_path(
        &thin_path,
        &AuditOptions {
            forbidden,
            ..AuditOptions::default()
        },
    )
    .expect("audit thin archive via audit_path");
    assert!(!rep.passed());
    assert_eq!(
        rep.members_scanned,
        vec!["base.o".to_string(), "subdir/nested/fma_unit.o".to_string()]
    );
    assert_eq!(rep.total_violations, 1);
    assert_eq!(
        rep.findings[0].member.as_deref(),
        Some("subdir/nested/fma_unit.o")
    );

    // End-to-end CLI check on synthetic thin archive (cross-platform!)
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let cli_out = Command::new(bin)
        .args([
            "check",
            thin_path.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "json",
        ])
        .output()
        .expect("run isa-audit check on synthetic thin archive");
    assert_eq!(cli_out.status.code(), Some(1));
    let jtxt = String::from_utf8_lossy(&cli_out.stdout);
    assert!(jtxt.contains("\"member\": \"subdir/nested/fma_unit.o\""));

    // Missing external member returns typed MissingThinMember error
    let mut missing_thin = Vec::from(*THIN_ARCHIVE_MAGIC);
    push_ar_member(&mut missing_thin, "//", b"subdir/does_not_exist.o/\n");
    push_thin_member_header(&mut missing_thin, "/0", 64);
    assert!(matches!(
        OwnedArchive::from_thin_bytes(&missing_thin, &dir),
        Err(ArchiveError::MissingThinMember { ref name, .. }) if name == "subdir/does_not_exist.o"
    ));

    // Non-regular target file (e.g. a directory) is rejected cleanly before fs::read
    let mut dir_thin = Vec::from(*THIN_ARCHIVE_MAGIC);
    push_thin_member_header(&mut dir_thin, "subdir/", 0);
    assert!(matches!(
        OwnedArchive::from_thin_bytes(&dir_thin, &dir),
        Err(ArchiveError::ThinMemberIo { ref name, ref message })
            if name == "subdir" && message.contains("not a regular file")
    ));

    // Empty thin archive succeeds cleanly without needing member lookups
    let empty_thin = Vec::from(*THIN_ARCHIVE_MAGIC);
    let empty_owned =
        OwnedArchive::from_thin_bytes(&empty_thin, &dir).expect("empty thin archive parses");
    assert!(empty_owned.members.is_empty());

    // Path traversal attempts return typed UnsafeThinMemberPath error
    for evil in [
        "../escape.o",
        "subdir/../../escape.o",
        "/etc/passwd",
        "C:evil.o",
    ] {
        let mut evil_thin = Vec::from(*THIN_ARCHIVE_MAGIC);
        let entry = format!("{evil}/\n");
        push_ar_member(&mut evil_thin, "//", entry.as_bytes());
        push_thin_member_header(&mut evil_thin, "/0", 64);
        assert_eq!(
            OwnedArchive::from_thin_bytes(&evil_thin, &dir),
            Err(ArchiveError::UnsafeThinMemberPath {
                name: evil.to_string(),
            }),
            "expected UnsafeThinMemberPath for '{evil}'"
        );
    }

    // Byte-by-byte truncation safety on thin archive header parsing
    for cut in 0..thin.len() {
        let res = ThinArchive::parse(&thin[..cut]);
        if cut < THIN_ARCHIVE_MAGIC.len() {
            assert!(res.is_err());
        }
    }
    assert!(ThinArchive::parse(&thin).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(unix, target_arch = "x86_64"))]
#[test]
fn cli_audits_and_diffs_real_gnu_thin_archives() {
    let has_gpp = Command::new("g++").arg("--version").output().is_ok();
    let has_gnu_ar = Command::new("ar")
        .arg("--version")
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .to_ascii_lowercase()
                    .contains("gnu")
        })
        .unwrap_or(false);
    if !has_gpp || !has_gnu_ar {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let dir = std::env::temp_dir().join(format!("isa_audit_thin_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let nested = dir.join("subdir").join("nested");
    fs::create_dir_all(&nested).expect("create temp dir");

    let base_cpp = dir.join("base_unit.cpp");
    let fma_cpp = nested.join("very_long_fma_thin_module.cpp");
    let base_o = dir.join("base_unit.o");
    let fma_o = nested.join("very_long_fma_thin_module.o");

    fs::write(
        &base_cpp,
        "extern \"C\" int thin_add(int a, int b) { return a + b; }\n",
    )
    .expect("write base_cpp");
    fs::write(
        &fma_cpp,
        "#include <immintrin.h>\nextern \"C\" __m256 fma_thin_kernel(__m256 a, __m256 b, __m256 c) { return _mm256_fmadd_ps(a, b, c); }\n",
    )
    .expect("write fma_cpp");

    assert!(Command::new("g++")
        .args([
            "-O2",
            "-c",
            base_cpp.to_str().unwrap(),
            "-o",
            base_o.to_str().unwrap()
        ])
        .status()
        .expect("compile base_o")
        .success());
    assert!(Command::new("g++")
        .args([
            "-O2",
            "-mfma",
            "-c",
            fma_cpp.to_str().unwrap(),
            "-o",
            fma_o.to_str().unwrap()
        ])
        .status()
        .expect("compile fma_o")
        .success());

    let a1 = Command::new("ar")
        .current_dir(&dir)
        .args(["rcsT", "libbase_thin.a", "base_unit.o"])
        .output()
        .expect("run ar rcsT libbase_thin.a");
    if !a1.status.success() {
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let a2 = Command::new("ar")
        .current_dir(&dir)
        .args([
            "rcsT",
            "libfma_thin.a",
            "base_unit.o",
            "subdir/nested/very_long_fma_thin_module.o",
        ])
        .output()
        .expect("run ar rcsT libfma_thin.a");
    assert!(
        a2.status.success(),
        "ar rcsT failed: {}",
        String::from_utf8_lossy(&a2.stderr)
    );

    let lib_base = dir.join("libbase_thin.a");
    let lib_fma = dir.join("libfma_thin.a");

    let check_fail = Command::new(bin)
        .args([
            "check",
            lib_fma.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "json",
        ])
        .output()
        .expect("run check on live thin archive");
    assert_eq!(check_fail.status.code(), Some(1));
    let jtxt = String::from_utf8_lossy(&check_fail.stdout);
    assert!(
        jtxt.contains("\"member\": \"subdir/nested/very_long_fma_thin_module.o\""),
        "expected nested thin member name in JSON output:\n{jtxt}"
    );
    assert!(
        jtxt.contains("\"symbol\": \"fma_thin_kernel\""),
        "expected fma_thin_kernel symbol in JSON output:\n{jtxt}"
    );

    let check_pass = Command::new(bin)
        .args(["check", lib_fma.to_str().unwrap(), "--target", "x86-64-v3"])
        .output()
        .expect("run check pass on live thin archive");
    assert_eq!(check_pass.status.code(), Some(0));

    let diff_reg = Command::new(bin)
        .args([
            "diff",
            lib_base.to_str().unwrap(),
            lib_fma.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("run diff on live thin archives");
    assert_eq!(diff_reg.status.code(), Some(1));
    let dtxt = String::from_utf8_lossy(&diff_reg.stdout);
    assert!(dtxt.contains("\"regressed\": true"));
    assert!(dtxt.contains("\"fma3\""));

    let _ = fs::remove_dir_all(&dir);
}
