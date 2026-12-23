use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = env::temp_dir().join(format!(
        "isa_audit_diff_csv_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn make_elf64_x86_with_sym(code: &[u8], sym_name: &str) -> Vec<u8> {
    let mut strtab = Vec::new();
    strtab.push(0);
    let name_off = strtab.len() as u32;
    strtab.extend_from_slice(sym_name.as_bytes());
    strtab.push(0);

    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let sym_size = 24usize;
    let symtab_len = sym_size * 2;

    let text_off = 64usize;
    let symtab_off = text_off + code.len();
    let strtab_off = symtab_off + symtab_len;
    let shstrtab_off = strtab_off + strtab.len();
    let shoff_raw = shstrtab_off + shstrtab.len();
    let shoff = (shoff_raw + 7) & !7;

    let mut buf = Vec::with_capacity(shoff + 5 * 64);
    buf.extend_from_slice(b"\x7fELF");
    buf.push(2);
    buf.push(1);
    buf.push(1);
    buf.extend_from_slice(&[0u8; 9]);
    push_u16(&mut buf, 2);
    push_u16(&mut buf, 62);
    push_u32(&mut buf, 1);
    push_u64(&mut buf, 0x400000);
    push_u64(&mut buf, 0);
    push_u64(&mut buf, shoff as u64);
    push_u32(&mut buf, 0);
    push_u16(&mut buf, 64);
    push_u16(&mut buf, 0);
    push_u16(&mut buf, 0);
    push_u16(&mut buf, 64);
    push_u16(&mut buf, 5);
    push_u16(&mut buf, 4);

    buf.extend_from_slice(code);

    // Null symbol
    buf.extend_from_slice(&[0u8; 24]);
    // Function symbol covering `.text`
    push_u32(&mut buf, name_off);
    buf.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
    buf.push(0);
    push_u16(&mut buf, 1);
    push_u64(&mut buf, 0x400000);
    push_u64(&mut buf, code.len() as u64);

    buf.extend_from_slice(&strtab);
    buf.extend_from_slice(&shstrtab);
    while buf.len() < shoff {
        buf.push(0);
    }

    let push_sh = |b: &mut Vec<u8>,
                   sh_name: u32,
                   sh_type: u32,
                   sh_flags: u64,
                   sh_addr: u64,
                   sh_offset: u64,
                   sh_size: u64,
                   sh_link: u32,
                   sh_info: u32,
                   sh_entsize: u64| {
        push_u32(b, sh_name);
        push_u32(b, sh_type);
        push_u64(b, sh_flags);
        push_u64(b, sh_addr);
        push_u64(b, sh_offset);
        push_u64(b, sh_size);
        push_u32(b, sh_link);
        push_u32(b, sh_info);
        push_u64(b, 16);
        push_u64(b, sh_entsize);
    };

    push_sh(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_sh(
        &mut buf,
        1,
        1,
        6,
        0x400000,
        text_off as u64,
        code.len() as u64,
        0,
        0,
        0,
    );
    push_sh(
        &mut buf,
        7,
        2,
        0,
        0,
        symtab_off as u64,
        symtab_len as u64,
        3,
        1,
        24,
    );
    push_sh(
        &mut buf,
        15,
        3,
        0,
        0,
        strtab_off as u64,
        strtab.len() as u64,
        0,
        0,
        0,
    );
    push_sh(
        &mut buf,
        23,
        3,
        0,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        0,
    );

    buf
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_isa-audit"))
        .args(args)
        .output()
        .unwrap()
}

fn parse_csv(csv: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {}
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[test]
fn cli_diff_csv_single_recursive_and_by_symbol() {
    let dir = temp_dir("suite");
    let old_dir = dir.join("old");
    let new_dir = dir.join("new");
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(&new_dir).unwrap();

    // Baseline x86-64: NOP; RET
    let base_code = [0x90, 0xC3];
    // AVX2 x86-64: VPADDD ymm0, ymm0, ymm0 (C5 FD FE C0); RET
    let avx2_code = [0xC5, 0xFD, 0xFE, 0xC0, 0xC3];

    let old_bin = old_dir.join("fast.elf");
    let new_bin = new_dir.join("fast.elf");
    fs::write(&old_bin, make_elf64_x86_with_sym(&base_code, "mix,core")).unwrap();
    fs::write(&new_bin, make_elf64_x86_with_sym(&avx2_code, "mix,core")).unwrap();

    fs::write(
        old_dir.join("shrink.elf"),
        make_elf64_x86_with_sym(&avx2_code, "old_simd"),
    )
    .unwrap();
    fs::write(
        new_dir.join("shrink.elf"),
        make_elf64_x86_with_sym(&base_code, "old_simd"),
    )
    .unwrap();
    fs::write(
        old_dir.join("gone.elf"),
        make_elf64_x86_with_sym(&base_code, "gone_fn"),
    )
    .unwrap();
    fs::write(
        new_dir.join("added.elf"),
        make_elf64_x86_with_sym(&base_code, "added_fn"),
    )
    .unwrap();

    // 1. Single-binary diff with --format csv --by-symbol --fail-on-regression -> exit 1 + RFC 4180 escaping
    let single = run_cli(&[
        "diff",
        old_bin.to_str().unwrap(),
        new_bin.to_str().unwrap(),
        "--format",
        "csv",
        "--by-symbol",
        "--fail-on-regression",
    ]);
    assert_eq!(single.status.code(), Some(1));
    let single_rows = parse_csv(&String::from_utf8_lossy(&single.stdout));
    assert_eq!(single_rows.len(), 2);
    assert_eq!(single_rows[1][1], "regressed");
    assert_eq!(single_rows[1][2], "x86-64");
    assert_eq!(single_rows[1][5], "x86-64-v1");
    assert_eq!(single_rows[1][6], "x86-64-v3");
    assert_eq!(single_rows[1][9], "avx2");
    assert_eq!(single_rows[1][12], "baseline:2:1:-1;avx2:0:1:+1");
    assert_eq!(single_rows[1][13], "true");
    assert_eq!(single_rows[1][14], "+avx2:mix,core(1)");

    // 2. Recursive directory diff --format csv --ignore avx2 --out ... -> exit 0, regressed=false on fast.elf
    let csv_out_path = dir.join("dir_diff.csv");
    let dir_res = run_cli(&[
        "diff",
        "-r",
        old_dir.to_str().unwrap(),
        new_dir.to_str().unwrap(),
        "--ignore",
        "avx2",
        "--format",
        "csv",
        "--fail-on-regression",
        "--out",
        csv_out_path.to_str().unwrap(),
    ]);
    assert_eq!(
        dir_res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dir_res.stderr)
    );
    let dir_csv = fs::read_to_string(&csv_out_path).unwrap();
    let dir_rows = parse_csv(&dir_csv);
    assert_eq!(dir_rows.len(), 5);
    let fast_row = dir_rows.iter().find(|r| r[0] == "fast.elf").unwrap();
    assert_eq!(fast_row[1], "unchanged");
    assert_eq!(fast_row[11], "avx2");
    assert_eq!(fast_row[13], "false");

    let shrink_row = dir_rows.iter().find(|r| r[0] == "shrink.elf").unwrap();
    assert_eq!(shrink_row[1], "improved");
    assert_eq!(shrink_row[10], "avx2");
    assert_eq!(shrink_row[12], "baseline:1:2:+1;avx2:1:0:-1");

    let added_row = dir_rows.iter().find(|r| r[0] == "added.elf").unwrap();
    assert_eq!(added_row[1], "added_file");
    let removed_row = dir_rows.iter().find(|r| r[0] == "gone.elf").unwrap();
    assert_eq!(removed_row[1], "removed_file");

    let _ = fs::remove_dir_all(&dir);
}
