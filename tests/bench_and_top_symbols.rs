use std::fs;
use std::path::PathBuf;
use std::process::Command;

use isa_audit::snapshot::parse_json_snapshot;

/// Minimal strict RFC 8259 JSON validator (verifies zero syntax/trailing-comma/escaping bugs).
fn validate_rfc8259_json(src: &str) -> Result<(), String> {
    let bytes = src.as_bytes();
    let mut pos = 0usize;

    fn skip_ws(b: &[u8], p: &mut usize) {
        while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
    }

    fn parse_str(b: &[u8], p: &mut usize) -> Result<(), String> {
        if b.get(*p) != Some(&b'"') {
            return Err(format!("expected '\"' at {p}", p = *p));
        }
        *p += 1;
        while *p < b.len() {
            match b[*p] {
                b'"' => {
                    *p += 1;
                    return Ok(());
                }
                b'\\' => {
                    *p += 1;
                    match b.get(*p).copied() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *p += 1,
                        Some(b'u') => {
                            *p += 1;
                            for _ in 0..4 {
                                match b.get(*p).copied() {
                                    Some(c) if c.is_ascii_hexdigit() => *p += 1,
                                    _ => return Err(format!("invalid \\u escape at {}", *p)),
                                }
                            }
                        }
                        _ => return Err(format!("invalid escape at {}", *p)),
                    }
                }
                c if c < 0x20 => return Err(format!("unescaped control byte 0x{c:02x} at {}", *p)),
                _ => *p += 1,
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_num(b: &[u8], p: &mut usize) -> Result<(), String> {
        if b.get(*p) == Some(&b'-') {
            *p += 1;
        }
        match b.get(*p).copied() {
            Some(b'0') => *p += 1,
            Some(b'1'..=b'9') => {
                *p += 1;
                while matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                    *p += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at {}", *p)),
        }
        if b.get(*p) == Some(&b'.') {
            *p += 1;
            if !matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                return Err(format!("invalid JSON fraction at {}", *p));
            }
            while matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                *p += 1;
            }
        }
        if matches!(b.get(*p).copied(), Some(b'e' | b'E')) {
            *p += 1;
            if matches!(b.get(*p).copied(), Some(b'+' | b'-')) {
                *p += 1;
            }
            if !matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                return Err(format!("invalid JSON exponent at {}", *p));
            }
            while matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                *p += 1;
            }
        }
        Ok(())
    }

    fn parse_val(b: &[u8], p: &mut usize) -> Result<(), String> {
        skip_ws(b, p);
        match b.get(*p).copied() {
            Some(b'"') => parse_str(b, p),
            Some(b'-' | b'0'..=b'9') => parse_num(b, p),
            Some(b'{') => {
                *p += 1;
                skip_ws(b, p);
                if b.get(*p) == Some(&b'}') {
                    *p += 1;
                    return Ok(());
                }
                loop {
                    skip_ws(b, p);
                    parse_str(b, p)?;
                    skip_ws(b, p);
                    if b.get(*p) != Some(&b':') {
                        return Err(format!("expected ':' at {}", *p));
                    }
                    *p += 1;
                    parse_val(b, p)?;
                    skip_ws(b, p);
                    match b.get(*p).copied() {
                        Some(b',') => *p += 1,
                        Some(b'}') => {
                            *p += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or '}}' at {}", *p)),
                    }
                }
            }
            Some(b'[') => {
                *p += 1;
                skip_ws(b, p);
                if b.get(*p) == Some(&b']') {
                    *p += 1;
                    return Ok(());
                }
                loop {
                    parse_val(b, p)?;
                    skip_ws(b, p);
                    match b.get(*p).copied() {
                        Some(b',') => *p += 1,
                        Some(b']') => {
                            *p += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or ']' at {}", *p)),
                    }
                }
            }
            Some(b't') if b[*p..].starts_with(b"true") => {
                *p += 4;
                Ok(())
            }
            Some(b'f') if b[*p..].starts_with(b"false") => {
                *p += 5;
                Ok(())
            }
            Some(b'n') if b[*p..].starts_with(b"null") => {
                *p += 4;
                Ok(())
            }
            _ => Err(format!("unexpected JSON token at {}", *p)),
        }
    }

    parse_val(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing JSON content at byte {pos}"));
    }
    Ok(())
}

/// Builds a valid x86-64 ELF64 binary with `.text` and `STT_FUNC` symbols in `.symtab`/`.strtab`.
fn build_x86_elf_with_symbols(funcs: &[(&str, &[u8])]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut text = Vec::new();
    let mut sym_records: Vec<(u32, u64, u64)> = Vec::new();
    let mut strtab: Vec<u8> = vec![0];

    for &(name, code) in funcs {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let addr = text_vaddr + text.len() as u64;
        text.extend_from_slice(code);
        sym_records.push((name_off, addr, code.len() as u64));
    }

    // Build .symtab: null entry + one STT_FUNC (STB_GLOBAL = 1, STT_FUNC = 2 => info = 0x12) per func
    let mut symtab = vec![0u8; 24];
    for &(st_name, st_value, st_size) in &sym_records {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&st_name.to_le_bytes());
        sym[4] = 0x12; // STB_GLOBAL | STT_FUNC
        sym[5] = 0;
        sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // shndx = 1 (.text)
        sym[8..16].copy_from_slice(&st_value.to_le_bytes());
        sym[16..24].copy_from_slice(&st_size.to_le_bytes());
        symtab.extend_from_slice(&sym);
    }

    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut buf = vec![0u8; 64];

    let text_off = buf.len() as u64;
    buf.extend_from_slice(&text);
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&symtab);
    let strtab_off = buf.len() as u64;
    buf.extend_from_slice(&strtab);
    let shstrtab_off = buf.len() as u64;
    buf.extend_from_slice(shstrtab);
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shoff = buf.len() as u64;

    #[allow(clippy::too_many_arguments)]
    let push_shdr = |out: &mut Vec<u8>,
                     sh_name: u32,
                     sh_type: u32,
                     sh_flags: u64,
                     sh_addr: u64,
                     sh_offset: u64,
                     sh_size: u64,
                     sh_link: u32,
                     sh_info: u32,
                     sh_entsize: u64| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[16..24].copy_from_slice(&sh_addr.to_le_bytes());
        sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
        sh[40..44].copy_from_slice(&sh_link.to_le_bytes());
        sh[44..48].copy_from_slice(&sh_info.to_le_bytes());
        sh[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
        out.extend_from_slice(&sh);
    };

    // 0: NULL
    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // 1: .text (offset 1 in shstrtab)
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
        0,
    );
    // 2: .symtab (offset 7 in shstrtab), link = 3 (.strtab), entsize = 24
    push_shdr(
        &mut buf,
        7,
        2,
        0,
        0,
        symtab_off,
        symtab.len() as u64,
        3,
        1,
        24,
    );
    // 3: .strtab (offset 15 in shstrtab)
    push_shdr(
        &mut buf,
        15,
        3,
        0,
        0,
        strtab_off,
        strtab.len() as u64,
        0,
        0,
        0,
    );
    // 4: .shstrtab (offset 23 in shstrtab)
    push_shdr(
        &mut buf,
        23,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
        0,
        0,
        0,
    );

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&4u16.to_le_bytes());
    buf
}

fn repeat_insn(insn: &[u8], count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(insn.len() * count + 1);
    for _ in 0..count {
        out.extend_from_slice(insn);
    }
    out.push(0xC3); // ret (baseline)
    out
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isa_audit_{label}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cli_bench_multi_arch_single_and_all_text_and_json() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let tmp = unique_temp_dir("bench_multi_arch");

    // 1. Single synthetic architectures in text format
    for arch in ["x86-64", "aarch64", "riscv64"] {
        let out = Command::new(bin)
            .args(["bench", "--arch", arch, "--iterations", "2"])
            .output()
            .expect("run bench --arch single");
        assert_eq!(
            out.status.code(),
            Some(0),
            "bench --arch {arch} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&format!("synthetic:{arch}")));
        assert!(stdout.contains(&format!("arch             : {arch}")));
        assert!(stdout.contains("MiB/s"));
        assert!(stdout.contains("M insns/s"));
        assert!(stdout.contains("ns/insn"));
    }

    // 2. Single synthetic architecture in JSON written via --out
    let arm_json_path = tmp.join("bench_aarch64.json");
    let arm_out = Command::new(bin)
        .args([
            "bench",
            "--arch=aarch64",
            "--iterations=2",
            "--format=json",
            "--out",
            arm_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("run bench --arch=aarch64 --format=json");
    assert_eq!(arm_out.status.code(), Some(0));
    assert!(arm_out.stdout.is_empty());
    let arm_json = fs::read_to_string(&arm_json_path).expect("read bench_aarch64.json");
    validate_rfc8259_json(&arm_json).expect("bench aarch64 JSON must be valid RFC 8259");
    assert!(arm_json.contains("\"mode\": \"bench\""));
    assert!(arm_json.contains("\"arch\": \"aarch64\""));
    assert!(arm_json.contains("\"mib_per_sec\":"));
    assert!(arm_json.contains("\"insns_per_sec\":"));
    assert!(arm_json.contains("\"m_insns_per_sec\":"));
    assert!(arm_json.contains("\"ns_per_insn\":"));

    // 3. Multi-arch suite (`--arch all`) in text and JSON
    let all_text = Command::new(bin)
        .args(["bench", "--arch", "all", "--iterations", "2"])
        .output()
        .expect("run bench --arch all text");
    assert_eq!(all_text.status.code(), Some(0));
    let all_stdout = String::from_utf8_lossy(&all_text.stdout);
    assert!(all_stdout.contains("ARCH"));
    assert!(all_stdout.contains("MiB/s"));
    assert!(all_stdout.contains("M INSNS/s"));
    assert!(all_stdout.contains("ns/INSN"));
    assert!(all_stdout.contains("x86-64"));
    assert!(all_stdout.contains("aarch64"));
    assert!(all_stdout.contains("riscv64"));

    let all_json_out = Command::new(bin)
        .args([
            "bench",
            "--arch",
            "all",
            "--iterations",
            "2",
            "--format",
            "json",
        ])
        .output()
        .expect("run bench --arch all json");
    assert_eq!(all_json_out.status.code(), Some(0));
    let all_json = String::from_utf8_lossy(&all_json_out.stdout);
    validate_rfc8259_json(&all_json).expect("bench --arch all JSON must be valid RFC 8259");
    assert!(all_json.contains("\"mode\": \"bench\""));
    assert!(all_json.contains("\"arch\": \"all\""));
    assert!(all_json.contains("\"results\": ["));
    assert!(all_json.contains("\"arch\": \"x86-64\""));
    assert!(all_json.contains("\"arch\": \"aarch64\""));
    assert!(all_json.contains("\"arch\": \"riscv64\""));
    assert!(all_json.contains("\"ns_per_insn\":"));
    assert!(all_json.contains("\"insns_per_sec\":"));

    // 4. Validation error guards (exit 2)
    let dummy_elf = tmp.join("sample.elf");
    fs::write(
        &dummy_elf,
        build_x86_elf_with_symbols(&[("f", &[0x90, 0xC3])]),
    )
    .expect("write dummy ELF");

    for bad_args in [
        vec!["bench"],
        vec!["bench", "--arch", "all", dummy_elf.to_str().unwrap()],
        vec!["bench", "--arch", "mips64"],
        vec!["bench", "--arch", "riscv64", "--iterations", "0"],
    ] {
        let res = Command::new(bin)
            .args(&bad_args)
            .output()
            .expect("run invalid bench args");
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for {:?}; stderr: {}",
            bad_args,
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_top_symbols_ranks_truncates_and_validates_across_all_formats() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let tmp = unique_temp_dir("top_symbols_single");
    let elf_path = tmp.join("ranked.elf");

    // AVX: vaddps xmm0, xmm1, xmm2 (c5 f0 58 c2)
    let avx = [0xC5, 0xF0, 0x58, 0xC2];
    // FMA3: vfmadd213ps ymm0, ymm1, ymm2 (c4 e2 75 a8 c2)
    let fma3 = [0xC4, 0xE2, 0x75, 0xA8, 0xC2];
    // POPCNT: popcnt eax, ecx (f3 0f b8 c1)
    let popcnt = [0xF3, 0x0F, 0xB8, 0xC1];

    // Deliberately place sym_beta before sym_alpha and give sym_v3_single a higher profile rank
    // (x86-64-v3) with fewer instructions (1) to prove --top-symbols ranks descending by count
    // with deterministic alphabetical tie-break on symbol name.
    let c_beta = repeat_insn(&avx, 3);
    let c_alpha = repeat_insn(&avx, 3);
    let c_top = repeat_insn(&avx, 5);
    let c_v3 = repeat_insn(&fma3, 1);
    let c_low = repeat_insn(&popcnt, 2);

    let elf = build_x86_elf_with_symbols(&[
        ("sym_beta", &c_beta),
        ("sym_alpha", &c_alpha),
        ("sym_top", &c_top),
        ("sym_v3_single", &c_v3),
        ("sym_z_low", &c_low),
    ]);
    fs::write(&elf_path, &elf).expect("write ranked.elf");

    // 1. scan --by-symbol --top-symbols 2 (text)
    let text_out = Command::new(bin)
        .args([
            "scan",
            elf_path.to_str().unwrap(),
            "--by-symbol",
            "--top-symbols",
            "2",
        ])
        .output()
        .expect("run scan --top-symbols text");
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("Non-Baseline ISA Features by Symbol (showing 2 of 5):"));
    let pos_top = text.find("sym_top").expect("sym_top present");
    let pos_alpha = text.find("sym_alpha").expect("sym_alpha present");
    assert!(
        pos_top < pos_alpha,
        "sym_top (5) must precede sym_alpha (3)"
    );
    assert!(!text.contains("sym_beta"), "sym_beta must be truncated");
    assert!(
        !text.contains("sym_v3_single"),
        "sym_v3_single must be truncated"
    );
    assert!(!text.contains("sym_z_low"), "sym_z_low must be truncated");
    assert!(text.contains("... and 3 more symbols"));

    // 2. scan --top-symbols=2 without explicit --by-symbol implies --by-symbol (json)
    let json_out = Command::new(bin)
        .args([
            "scan",
            elf_path.to_str().unwrap(),
            "--top-symbols=2",
            "--format=json",
        ])
        .output()
        .expect("run scan --top-symbols json");
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    validate_rfc8259_json(&json).expect("scan --top-symbols JSON must be valid RFC 8259");
    assert!(json.contains("\"truncated_symbols\": 3"));
    let snap = parse_json_snapshot(&json).expect("snapshot parser accepts truncated_symbols JSON");
    let reports = snap.into_reports(None).expect("snapshot into_reports");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].truncated_symbols, 3);
    let syms = reports[0].by_symbol.as_ref().expect("by_symbol present");
    let names: Vec<&str> = syms.iter().map(|s| s.symbol.as_str()).collect();
    assert_eq!(names, vec!["sym_top", "sym_alpha"]);

    // 3. scan --by-symbol --top-symbols 2 (markdown)
    let md_out = Command::new(bin)
        .args([
            "scan",
            elf_path.to_str().unwrap(),
            "--by-symbol",
            "--top-symbols",
            "2",
            "--format",
            "markdown",
        ])
        .output()
        .expect("run scan --top-symbols markdown");
    assert_eq!(md_out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("#### Non-Baseline ISA Features by Symbol (showing 2 of 5)"));
    assert!(md.contains("`sym_top`"));
    assert!(md.contains("`sym_alpha`"));
    assert!(!md.contains("`sym_beta`"));
    assert!(md.contains("_... and 3 more symbols_"));

    // 4. scan --by-symbol --top-symbols 2 (html)
    let html_out = Command::new(bin)
        .args([
            "scan",
            elf_path.to_str().unwrap(),
            "--by-symbol",
            "--top-symbols",
            "2",
            "--format",
            "html",
        ])
        .output()
        .expect("run scan --top-symbols html");
    assert_eq!(html_out.status.code(), Some(0));
    let html = String::from_utf8_lossy(&html_out.stdout);
    assert!(html.contains("Non-Baseline ISA Features by Symbol (showing 2 of 5)"));
    assert!(html.contains("<code>sym_top</code>"));
    assert!(html.contains("<code>sym_alpha</code>"));
    assert!(!html.contains("<code>sym_beta</code>"));
    assert!(html.contains("... and 3 more symbols"));

    // 5. check --target x86-64-v2 --by-symbol --top-symbols 2 exits 1 across text/json/markdown/html
    for fmt in ["text", "json", "markdown", "html"] {
        let check_out = Command::new(bin)
            .args([
                "check",
                elf_path.to_str().unwrap(),
                "--target",
                "x86-64-v2",
                "--by-symbol",
                "--top-symbols",
                "2",
                "--format",
                fmt,
            ])
            .output()
            .expect("run check --top-symbols");
        assert_eq!(check_out.status.code(), Some(1), "check {fmt} must exit 1");
        let stdout = String::from_utf8_lossy(&check_out.stdout);
        assert!(stdout.contains("sym_top"));
        assert!(stdout.contains("sym_alpha"));
        if fmt == "json" {
            validate_rfc8259_json(&stdout).expect("check json valid");
            assert!(stdout.contains("\"truncated_symbols\": 3"));
        } else {
            assert!(stdout.contains("... and 3 more symbols"));
        }
    }

    // 6. --top-symbols 0 and non-numeric validation errors (exit 2)
    for bad in [
        vec!["scan", elf_path.to_str().unwrap(), "--top-symbols", "0"],
        vec![
            "check",
            elf_path.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--top-symbols=0",
        ],
        vec!["scan", elf_path.to_str().unwrap(), "--top-symbols=bad"],
    ] {
        let res = Command::new(bin)
            .args(&bad)
            .output()
            .expect("run bad top-symbols");
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for {:?}; stderr: {}",
            bad,
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_top_symbols_batch_directory_aggregates_and_truncates() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let tmp = unique_temp_dir("top_symbols_batch");

    let avx = [0xC5, 0xF0, 0x58, 0xC2];
    let a_five = repeat_insn(&avx, 5);
    let a_two = repeat_insn(&avx, 2);
    let a_one = repeat_insn(&avx, 1);
    let b_four = repeat_insn(&avx, 4);
    let b_three = repeat_insn(&avx, 3);
    let b_one = repeat_insn(&avx, 1);

    fs::write(
        tmp.join("a.elf"),
        build_x86_elf_with_symbols(&[("a_five", &a_five), ("a_two", &a_two), ("a_one", &a_one)]),
    )
    .expect("write a.elf");
    fs::write(
        tmp.join("b.elf"),
        build_x86_elf_with_symbols(&[
            ("b_four", &b_four),
            ("b_three", &b_three),
            ("b_one", &b_one),
        ]),
    )
    .expect("write b.elf");

    for fmt in ["text", "markdown", "html"] {
        let out = Command::new(bin)
            .args([
                "scan",
                "-r",
                tmp.to_str().unwrap(),
                "--by-symbol",
                "--top-symbols",
                "2",
                "--format",
                fmt,
            ])
            .output()
            .expect("run batch top-symbols");
        assert_eq!(out.status.code(), Some(0));
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("showing 2 of 6"),
            "batch {fmt} missing count:\n{s}"
        );
        let p_a = s.find("a_five").expect("a_five present");
        let p_b = s.find("b_four").expect("b_four present");
        assert!(
            p_a < p_b,
            "a_five (5) must precede b_four (4) in batch {fmt}"
        );
        assert!(
            !s.contains("b_three"),
            "b_three must be truncated in batch {fmt}"
        );
        assert!(
            !s.contains("a_two"),
            "a_two must be truncated in batch {fmt}"
        );
        assert!(
            s.contains("... and 4 more symbols"),
            "batch {fmt} missing omission summary:\n{s}"
        );
    }

    let json_out = Command::new(bin)
        .args([
            "scan",
            "-r",
            tmp.to_str().unwrap(),
            "--by-symbol",
            "--top-symbols",
            "2",
            "--format",
            "json",
        ])
        .output()
        .expect("run batch top-symbols json");
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    validate_rfc8259_json(&json).expect("batch top-symbols JSON must be valid RFC 8259");
    assert!(json.contains("\"truncated_symbols\": 2"));
    assert_eq!(json.matches("\"truncated_symbols\": 1").count(), 2);

    let _ = fs::remove_dir_all(&tmp);
}
