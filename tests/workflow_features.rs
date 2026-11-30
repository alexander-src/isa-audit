use std::fs;
use std::process::Command;

use isa_audit::isa::{IsaFeature, TargetProfile};
use isa_audit::snapshot::parse_json_snapshot;

/// Builds a minimal little-endian ELF64 binary with one executable `.text` section and named symbols.
fn build_elf64_with_symbols(e_machine: u16, symbols: &[(&str, &[u8])]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut text = Vec::new();
    let mut sym_spans: Vec<(String, u64, u64)> = Vec::new();
    for &(name, code) in symbols {
        let off = text.len() as u64;
        text.extend_from_slice(code);
        sym_spans.push((name.to_string(), text_vaddr + off, code.len() as u64));
    }

    let mut buf = vec![0u8; 64]; // ELF64 header placeholder
    let text_off = buf.len() as u64;
    buf.extend_from_slice(&text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut str_offsets = Vec::with_capacity(sym_spans.len());
    for (name, _, _) in &sym_spans {
        str_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for ((_, addr, size), name_off) in sym_spans.iter().zip(str_offsets.iter()) {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_off.to_le_bytes());
        sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // .text
        sym[8..16].copy_from_slice(&addr.to_le_bytes());
        sym[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&sym);
    }
    let symtab_size = ((sym_spans.len() + 1) * 24) as u64;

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
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

// x86-64 instructions
const X86_AVX_VADDPS: &[u8] = &[0xC5, 0xF4, 0x58, 0xC2, 0xC3]; // vaddps ymm0,ymm1,ymm2; ret
const X86_FMA3_VFMADD: &[u8] = &[0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3]; // vfmadd213ps xmm0,xmm1,xmm2; ret
const X86_AVX2_VPERMQ: &[u8] = &[0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B, 0xC3]; // vpermq ymm0,ymm1,0x1b; ret
const X86_BASELINE_RET: &[u8] = &[0x90, 0xC3]; // nop; ret

// AArch64 instructions
const ARM_CRC32B_RET: &[u8] = &[0x20, 0x40, 0xC2, 0x1A, 0xC0, 0x03, 0x5F, 0xD6]; // crc32b; ret
const ARM_SVE_ADD_RET: &[u8] = &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6]; // add z0.d, z1.d, z2.d; ret

#[test]
fn cli_baseline_json_snapshot_diff_single_binary_and_batch_vs_dir() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_snapshot_cli_{pid}"));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // 1. Single-binary JSON baseline round-trip (x86-64 + AArch64, with --by-symbol & --ignore)
    let v1_elf = root.join("app_v1.elf");
    let v2_elf = root.join("app_v2.elf");
    fs::write(
        &v1_elf,
        build_elf64_with_symbols(62, &[("avx_kernel", X86_AVX_VADDPS)]),
    )
    .unwrap();
    fs::write(
        &v2_elf,
        build_elf64_with_symbols(
            62,
            &[
                ("avx_kernel", X86_AVX_VADDPS),
                ("fma_hot", X86_FMA3_VFMADD),
                ("avx2_hot", X86_AVX2_VPERMQ),
            ],
        ),
    )
    .unwrap();

    let base_json = root.join("baseline.json");
    let scan_v1 = Command::new(bin)
        .args([
            "scan",
            v1_elf.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
            "--out",
            base_json.to_str().unwrap(),
        ])
        .output()
        .expect("scan v1 to json");
    assert_eq!(scan_v1.status.code(), Some(0));
    let base_text = fs::read_to_string(&base_json).unwrap();
    assert!(parse_json_snapshot(&base_text).is_ok());

    // Diff saved JSON baseline vs live binary v2 -> exit 1 with by-symbol attribution
    let diff_reg = Command::new(bin)
        .args([
            "diff",
            base_json.to_str().unwrap(),
            v2_elf.to_str().unwrap(),
            "--by-symbol",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff json vs live");
    assert_eq!(diff_reg.status.code(), Some(1));
    let out_reg = String::from_utf8_lossy(&diff_reg.stdout);
    assert!(out_reg.contains("avx-no-fma -> x86-64-v3"));
    assert!(out_reg.contains("fma_hot"));
    assert!(out_reg.contains("avx2_hot"));

    // Diff saved JSON baseline vs live binary with --ignore -> exit 0
    let diff_ign = Command::new(bin)
        .args([
            "diff",
            base_json.to_str().unwrap(),
            v2_elf.to_str().unwrap(),
            "--ignore",
            "fma3,avx2",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff json vs live ignored");
    assert_eq!(diff_ign.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&diff_ign.stdout).contains("IGNORED"));

    // Save v2 snapshot WITHOUT a `.json` file extension to verify header-based auto-detection
    let new_snap = root.join("snapshot_v2.snap");
    let scan_v2 = Command::new(bin)
        .args([
            "scan",
            v2_elf.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
            "--out",
            new_snap.to_str().unwrap(),
        ])
        .output()
        .expect("scan v2 to .snap");
    assert_eq!(scan_v2.status.code(), Some(0));

    // Diff JSON vs JSON (with --by-symbol + --format json)
    let diff_json_json = Command::new(bin)
        .args([
            "diff",
            base_json.to_str().unwrap(),
            new_snap.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff json vs json");
    assert_eq!(diff_json_json.status.code(), Some(1));
    let jj_out = String::from_utf8_lossy(&diff_json_json.stdout);
    assert!(jj_out.contains("\"regressed\": true"));
    assert!(jj_out.contains("\"added_by_symbol\": {"));
    assert!(jj_out.contains("\"symbol\": \"fma_hot\""));

    // Diff live binary v2 vs saved baseline JSON (reverse direction -> improvement, exit 0)
    let diff_rev = Command::new(bin)
        .args([
            "diff",
            v2_elf.to_str().unwrap(),
            base_json.to_str().unwrap(),
            "--by-symbol",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff live vs json");
    assert_eq!(diff_rev.status.code(), Some(0));
    let rev_out = String::from_utf8_lossy(&diff_rev.stdout);
    assert!(rev_out.contains("Removed ISA Features by Symbol:"));
    assert!(rev_out.contains("fma_hot"));

    // Malformed JSON baseline exits 2 with a clear JSON snapshot error
    let bad_json = root.join("broken.json");
    fs::write(&bad_json, "{ \"tool\": \"isa-audit\", \"arch\": ").unwrap();
    let bad_res = Command::new(bin)
        .args(["diff", bad_json.to_str().unwrap(), v2_elf.to_str().unwrap()])
        .output()
        .expect("diff broken json");
    assert_eq!(bad_res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_res.stderr).contains("invalid JSON snapshot"));

    // 2. Batch JSON snapshot vs live directory (both directions) and batch JSON vs batch JSON
    let dir_v1 = root.join("release_v1");
    let dir_v2 = root.join("release_v2");
    fs::create_dir_all(dir_v1.join("bin")).unwrap();
    fs::create_dir_all(dir_v1.join("sub")).unwrap();
    fs::create_dir_all(dir_v2.join("bin")).unwrap();
    fs::create_dir_all(dir_v2.join("sub")).unwrap();

    fs::write(
        dir_v1.join("bin/app.elf"),
        build_elf64_with_symbols(62, &[("avx_kernel", X86_AVX_VADDPS)]),
    )
    .unwrap();
    fs::write(
        dir_v1.join("sub/arm_worker.elf"),
        build_elf64_with_symbols(183, &[("crc_fn", ARM_CRC32B_RET)]),
    )
    .unwrap();
    fs::write(
        dir_v1.join("sub/retired.elf"),
        build_elf64_with_symbols(62, &[("noop", X86_BASELINE_RET)]),
    )
    .unwrap();

    fs::write(
        dir_v2.join("bin/app.elf"),
        build_elf64_with_symbols(
            62,
            &[
                ("avx_kernel", X86_AVX_VADDPS),
                ("new_fma_fn", X86_FMA3_VFMADD),
            ],
        ),
    )
    .unwrap();
    fs::write(
        dir_v2.join("sub/arm_worker.elf"),
        build_elf64_with_symbols(183, &[("sve_fn", ARM_SVE_ADD_RET)]),
    )
    .unwrap();
    fs::write(
        dir_v2.join("sub/added.elf"),
        build_elf64_with_symbols(62, &[("noop", X86_BASELINE_RET)]),
    )
    .unwrap();

    let batch_v1_json = root.join("batch_v1.json");
    let scan_dir_v1 = Command::new(bin)
        .args([
            "scan",
            "-r",
            dir_v1.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
            "--out",
            batch_v1_json.to_str().unwrap(),
        ])
        .output()
        .expect("scan dir v1");
    assert_eq!(scan_dir_v1.status.code(), Some(0));

    // Batch JSON baseline vs live directory dir_v2 (-r, --by-symbol, --format json)
    let batch_vs_dir = Command::new(bin)
        .args([
            "diff",
            batch_v1_json.to_str().unwrap(),
            dir_v2.to_str().unwrap(),
            "-r",
            "--by-symbol",
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff batch json vs dir");
    assert_eq!(batch_vs_dir.status.code(), Some(1));
    let bvd_out = String::from_utf8_lossy(&batch_vs_dir.stdout);
    assert!(bvd_out.contains("\"mode\": \"dir-diff\""));
    assert!(bvd_out.contains("\"regressed_count\": 2"));
    assert!(bvd_out.contains("\"rel_path\": \"bin/app.elf\""));
    assert!(bvd_out.contains("\"rel_path\": \"sub/arm_worker.elf\""));
    assert!(bvd_out.contains("\"added_files\": [\"sub/added.elf\"]"));
    assert!(bvd_out.contains("\"removed_files\": [\"sub/retired.elf\"]"));
    assert!(bvd_out.contains("\"symbol\": \"new_fma_fn\""));
    assert!(bvd_out.contains("\"symbol\": \"sve_fn\""));

    // Ignoring both expected additions passes exit 0
    let batch_vs_dir_ok = Command::new(bin)
        .args([
            "diff",
            batch_v1_json.to_str().unwrap(),
            dir_v2.to_str().unwrap(),
            "-r",
            "--ignore",
            "fma3,arm-sve",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff batch json vs dir ignored");
    assert_eq!(batch_vs_dir_ok.status.code(), Some(0));

    // Reverse direction: live directory dir_v2 vs batch_v1_json (both binaries lower ISA or remove features, except arm_worker re-adds crc32!)
    let dir_vs_batch = Command::new(bin)
        .args([
            "diff",
            dir_v2.to_str().unwrap(),
            batch_v1_json.to_str().unwrap(),
            "-r",
            "--ignore",
            "arm-crc32",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff dir vs batch json");
    assert_eq!(dir_vs_batch.status.code(), Some(0));

    // Batch JSON vs Batch JSON
    let batch_v2_json = root.join("batch_v2.json");
    let scan_dir_v2 = Command::new(bin)
        .args([
            "scan",
            "-r",
            dir_v2.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            batch_v2_json.to_str().unwrap(),
        ])
        .output()
        .expect("scan dir v2");
    assert_eq!(scan_dir_v2.status.code(), Some(0));

    let batch_vs_batch = Command::new(bin)
        .args([
            "diff",
            batch_v1_json.to_str().unwrap(),
            batch_v2_json.to_str().unwrap(),
            "--fail-on-regression",
        ])
        .output()
        .expect("diff batch vs batch");
    assert_eq!(batch_vs_batch.status.code(), Some(1));
    let bvb_out = String::from_utf8_lossy(&batch_vs_batch.stdout);
    assert!(bvb_out.contains("bin/app.elf"));
    assert!(bvb_out.contains("sub/arm_worker.elf"));

    // Single-binary JSON snapshot vs directory errors cleanly
    let single_vs_dir = Command::new(bin)
        .args([
            "diff",
            base_json.to_str().unwrap(),
            dir_v2.to_str().unwrap(),
        ])
        .output()
        .expect("diff single json vs dir");
    assert_eq!(single_vs_dir.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&single_vs_dir.stderr).contains("single-binary JSON snapshot"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_html_format_across_scan_check_diff_and_batch_with_xss_escaping() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_html_cli_{pid}"));
    let _ = fs::remove_dir_all(&root);
    let dir_a = root.join("v1");
    let dir_b = root.join("v2");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let xss_sym = "kern_<script>alert(\"x&'y\")</script>";
    let xss_sym_escaped = "kern_&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;";
    // NTFS forbids `<`, `>`, `"`, `|`, `?`, `*`, `:` in filenames; `&` and `'` are portable.
    let hostile_name = "app_&'1.elf";
    let hostile_name_escaped = "app_&amp;&#39;1.elf";
    let bin_v1 = dir_a.join(hostile_name);
    let bin_v2 = dir_b.join(hostile_name);

    fs::write(
        &bin_v1,
        build_elf64_with_symbols(62, &[("avx_safe", X86_AVX_VADDPS)]),
    )
    .unwrap();
    fs::write(
        &bin_v2,
        build_elf64_with_symbols(
            62,
            &[("avx_safe", X86_AVX_VADDPS), (xss_sym, X86_FMA3_VFMADD)],
        ),
    )
    .unwrap();

    // 1. scan --by-symbol --format html
    let scan_html = Command::new(bin)
        .args([
            "scan",
            bin_v2.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "html",
        ])
        .output()
        .expect("scan html");
    assert_eq!(scan_html.status.code(), Some(0));
    let sh = String::from_utf8_lossy(&scan_html.stdout);
    assert!(sh.starts_with("<!DOCTYPE html>"));
    assert!(sh.contains("prefers-color-scheme:dark"));
    assert!(
        !sh.contains("<script>"),
        "raw script tag leaked in scan HTML"
    );
    assert!(sh.contains(hostile_name_escaped));
    assert!(sh.contains(xss_sym_escaped));
    assert!(sh.contains("x86-64-v3"));

    // 2. check --target avx-no-fma --format html --out <file> (exit 1)
    let check_file = root.join("check.html");
    let check_html = Command::new(bin)
        .args([
            "check",
            bin_v2.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--by-symbol",
            "--format",
            "html",
            "--out",
            check_file.to_str().unwrap(),
        ])
        .output()
        .expect("check html");
    assert_eq!(check_html.status.code(), Some(1));
    assert!(check_html.stdout.is_empty());
    let ch = fs::read_to_string(&check_file).unwrap();
    assert!(ch.starts_with("<!DOCTYPE html>"));
    assert!(!ch.contains("<script>"));
    assert!(ch.contains("FAIL"));
    assert!(ch.contains("FORBIDDEN"));
    assert!(ch.contains("Forbidden Instruction Sites"));

    // 3. single diff --by-symbol --format html (exit 1)
    let diff_html = Command::new(bin)
        .args([
            "diff",
            bin_v1.to_str().unwrap(),
            bin_v2.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "html",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff html");
    assert_eq!(diff_html.status.code(), Some(1));
    let dh = String::from_utf8_lossy(&diff_html.stdout);
    assert!(dh.starts_with("<!DOCTYPE html>"));
    assert!(!dh.contains("<script>"));
    assert!(dh.contains("REGRESSED"));
    assert!(dh.contains("+ FMA3"));
    assert!(dh.contains("Added ISA Features by Symbol"));
    assert!(dh.contains(xss_sym_escaped));

    // 4. batch scan -r --format html and directory diff -r --format html
    let batch_html = Command::new(bin)
        .args([
            "scan",
            "-r",
            dir_b.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "html",
        ])
        .output()
        .expect("batch scan html");
    assert_eq!(batch_html.status.code(), Some(0));
    let bh = String::from_utf8_lossy(&batch_html.stdout);
    assert!(bh.contains("isa-audit Batch Report"));
    assert!(bh.contains(hostile_name_escaped));
    assert!(!bh.contains("<script>"));

    let dir_diff_html = Command::new(bin)
        .args([
            "diff",
            "-r",
            dir_a.to_str().unwrap(),
            dir_b.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "html",
            "--fail-on-regression",
        ])
        .output()
        .expect("dir diff html");
    assert_eq!(dir_diff_html.status.code(), Some(1));
    let ddh = String::from_utf8_lossy(&dir_diff_html.stdout);
    assert!(ddh.contains("isa-audit Directory Diff"));
    assert!(ddh.contains(hostile_name_escaped));
    assert!(!ddh.contains("<script>"));

    // 5. JSON snapshot with `<script>` in its recorded `"path"` field is safely escaped in HTML diff
    let xss_snap = root.join("xss_path_baseline.json");
    fs::write(
        &xss_snap,
        r#"{
  "tool": "isa-audit",
  "version": "0.6.0",
  "path": "build/<script>alert(\"x&'y\")</script>.elf",
  "arch": "x86-64",
  "total_instructions": 2,
  "features": {"baseline": 1, "avx": 1}
}"#,
    )
    .unwrap();
    let snap_diff_html = Command::new(bin)
        .args([
            "diff",
            xss_snap.to_str().unwrap(),
            bin_v2.to_str().unwrap(),
            "--format",
            "html",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff xss json snapshot html");
    assert_eq!(snap_diff_html.status.code(), Some(1));
    let sdh = String::from_utf8_lossy(&snap_diff_html.stdout);
    assert!(
        !sdh.contains("<script>"),
        "raw script tag leaked from JSON snapshot path"
    );
    assert!(sdh.contains("build/&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;.elf"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_explain_covers_features_profiles_aliases_list_json_and_errors() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let list_json_path = std::env::temp_dir().join(format!("isa_audit_explain_list_{pid}.json"));

    // 1. Single feature text + JSON
    let avx2_txt = Command::new(bin)
        .args(["explain", "avx2"])
        .output()
        .expect("explain avx2");
    assert_eq!(avx2_txt.status.code(), Some(0));
    let out = String::from_utf8_lossy(&avx2_txt.stdout);
    assert!(out.contains("ISA Feature: AVX2 (avx2)"));
    assert!(out.contains("min-profile   : x86-64-v3"));
    assert!(out.contains("-mavx2"));
    assert!(out.contains("-mno-avx2"));
    assert!(out.contains("-C target-feature=+avx2"));

    let lse_json = Command::new(bin)
        .args(["explain", "lse", "--format", "json"])
        .output()
        .expect("explain lse json");
    assert_eq!(lse_json.status.code(), Some(0));
    let lse_out = String::from_utf8_lossy(&lse_json.stdout);
    assert!(lse_out.contains("\"kind\": \"feature\""));
    assert!(lse_out.contains("\"id\": \"arm-lse\""));
    assert!(lse_out.contains("\"arch\": \"aarch64\""));
    assert!(lse_out.contains("\"min_profile\": \"armv8.1-a\""));

    // 2. Profile alias text + JSON
    let grav3 = Command::new(bin)
        .args(["explain", "graviton3", "--format=json"])
        .output()
        .expect("explain graviton3");
    assert_eq!(grav3.status.code(), Some(0));
    let g3_out = String::from_utf8_lossy(&grav3.stdout);
    assert!(g3_out.contains("\"kind\": \"profile\""));
    assert!(g3_out.contains("\"id\": \"neoverse-v1\""));
    assert!(g3_out.contains("-mcpu=neoverse-v1"));
    assert!(g3_out.contains("-C target-cpu=neoverse-v1"));

    // 3. --list in text and JSON --out covers every feature (61) and profile (15)
    let list_txt = Command::new(bin)
        .args(["explain", "--list"])
        .output()
        .expect("explain --list");
    assert_eq!(list_txt.status.code(), Some(0));
    let lt = String::from_utf8_lossy(&list_txt.stdout);
    for &p in TargetProfile::ALL {
        assert!(
            lt.contains(p.id()),
            "explain --list missing profile {}",
            p.id()
        );
    }
    for &f in IsaFeature::ALL {
        assert!(
            lt.contains(f.id()),
            "explain --list missing feature {}",
            f.id()
        );
    }

    let list_json = Command::new(bin)
        .args([
            "explain",
            "--list",
            "--format",
            "json",
            "--out",
            list_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("explain --list json");
    assert_eq!(list_json.status.code(), Some(0));
    assert!(list_json.stdout.is_empty());
    let lj = fs::read_to_string(&list_json_path).unwrap();
    assert!(lj.contains("\"mode\": \"explain-list\""));
    assert!(lj.contains("\"id\": \"avx512fp16\""));
    assert!(lj.contains("\"id\": \"arm-sve2\""));
    let _ = fs::remove_file(&list_json_path);

    // 4. Unknown name exits 2 with helpful hint
    let bad = Command::new(bin)
        .args(["explain", "not_a_real_isa"])
        .output()
        .expect("explain unknown");
    assert_eq!(bad.status.code(), Some(2));
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains("unknown ISA feature or target profile"));
    assert!(err.contains("explain --list"));
}
