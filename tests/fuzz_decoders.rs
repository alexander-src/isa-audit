use std::collections::BTreeMap;

use isa_audit::analyzer::{audit_input_matrix_multi, audit_input_multi, AuditOptions};
use isa_audit::archive::{Archive, ThinArchive, ARCHIVE_MAGIC, THIN_ARCHIVE_MAGIC};
use isa_audit::decoder_riscv64::decode_one_riscv64;
use isa_audit::isa::{IsaFeature, TargetArch};
use isa_audit::matrix::{
    render_matrix_csv, render_matrix_html, render_matrix_json, HtmlTheme, MatrixCell, MatrixEntry,
    MatrixReport,
};
use isa_audit::pe::{
    is_coff64_object, parse_coff64_object, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
};

struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 16) as u32
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *b = self.next_u8();
        }
    }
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
                let idx = rng.next_usize(out.len());
                out[idx] = rng.next_u8();
            }
            1 => {
                let idx = rng.next_usize(out.len());
                out[idx] ^= 1u8 << (rng.next_u8() % 8);
            }
            2 => {
                let idx = rng.next_usize(out.len());
                let extreme: u32 = match rng.next_u8() % 4 {
                    0 => 0,
                    1 => 0xFFFF,
                    2 => 0x7FFF_FFFF,
                    _ => u32::MAX,
                };
                let b = extreme.to_le_bytes();
                let take = b.len().min(out.len() - idx);
                out[idx..idx + take].copy_from_slice(&b[..take]);
            }
            3 => {
                let cut = rng.next_usize(out.len());
                out.truncate(cut);
            }
            4 => {
                if out.len() < 1536 {
                    let extra = 1 + rng.next_usize(20);
                    for _ in 0..extra {
                        out.push(rng.next_u8());
                    }
                }
            }
            _ => {
                let a = rng.next_usize(out.len());
                let b = rng.next_usize(out.len());
                out.swap(a, b);
            }
        }
    }
    out
}

fn push_ar_member(out: &mut Vec<u8>, raw_name: &str, payload: &[u8]) {
    let mut hdr = [b' '; 60];
    let nb = raw_name.as_bytes();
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

fn build_coff64_seed(machine: u16, code: &[u8]) -> Vec<u8> {
    let text_off: u32 = 20 + 40;
    let sym_off: u32 = text_off + code.len() as u32;
    let mut buf = vec![0u8; 20 + 40];
    buf[0..2].copy_from_slice(&machine.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[8..12].copy_from_slice(&sym_off.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());

    buf[20..25].copy_from_slice(b".text");
    buf[20 + 16..20 + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
    buf[20 + 20..20 + 24].copy_from_slice(&text_off.to_le_bytes());
    buf[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    buf.extend_from_slice(code);

    let mut sym1 = [0u8; 18];
    sym1[0..5].copy_from_slice(b"short");
    sym1[12..14].copy_from_slice(&1i16.to_le_bytes());
    sym1[16] = 2;
    buf.extend_from_slice(&sym1);

    let mut sym2 = [0u8; 18];
    sym2[4..8].copy_from_slice(&4u32.to_le_bytes());
    sym2[8..12].copy_from_slice(&2u32.to_le_bytes());
    sym2[12..14].copy_from_slice(&1i16.to_le_bytes());
    sym2[16] = 2;
    buf.extend_from_slice(&sym2);

    let name = b"adversarial_coff_long_symbol\0";
    let mut st = Vec::new();
    st.extend_from_slice(&((4 + name.len()) as u32).to_le_bytes());
    st.extend_from_slice(name);
    buf.extend_from_slice(&st);
    buf
}

/// Strict zero-dep RFC 4180 CSV parser returning parsed fields for round-trip verification.
fn parse_csv_strict(input: &str) -> Result<Vec<Vec<String>>, String> {
    let bytes = input.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut row: Vec<String> = Vec::new();
        loop {
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut field = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            field.push('"');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        field.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unclosed quote".to_string());
                }
                row.push(field);
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'\n' && bytes[i] != b'\r'
                {
                    if bytes[i] == b'"' {
                        return Err("bare quote in unquoted field".to_string());
                    }
                    i += 1;
                }
                row.push(input[start..i].to_string());
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
            }
            if i < bytes.len() {
                if bytes[i] == b'\r' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\n' {
                        i += 1;
                    }
                } else if bytes[i] == b'\n' {
                    i += 1;
                } else {
                    return Err(format!("trailing char after quote: {}", bytes[i]));
                }
            }
            break;
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Strict zero-dep RFC 8259 JSON validator verifying matrix JSON output under hostile strings.
fn validate_rfc8259_json(input: &str) -> Result<(), String> {
    struct V<'a> {
        b: &'a [u8],
        p: usize,
    }
    impl<'a> V<'a> {
        fn ws(&mut self) {
            while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\n' | b'\r') {
                self.p += 1;
            }
        }
        fn parse_val(&mut self, depth: usize) -> Result<(), String> {
            if depth > 64 {
                return Err("depth".into());
            }
            self.ws();
            let &c = self.b.get(self.p).ok_or("eof")?;
            match c {
                b'{' => {
                    self.p += 1;
                    self.ws();
                    if self.b.get(self.p) == Some(&b'}') {
                        self.p += 1;
                        return Ok(());
                    }
                    loop {
                        self.ws();
                        self.parse_str()?;
                        self.ws();
                        if self.b.get(self.p) != Some(&b':') {
                            return Err("expected ':'".into());
                        }
                        self.p += 1;
                        self.parse_val(depth + 1)?;
                        self.ws();
                        match self.b.get(self.p) {
                            Some(&b',') => self.p += 1,
                            Some(&b'}') => {
                                self.p += 1;
                                return Ok(());
                            }
                            _ => return Err("expected ',' or '}'".into()),
                        }
                    }
                }
                b'[' => {
                    self.p += 1;
                    self.ws();
                    if self.b.get(self.p) == Some(&b']') {
                        self.p += 1;
                        return Ok(());
                    }
                    loop {
                        self.parse_val(depth + 1)?;
                        self.ws();
                        match self.b.get(self.p) {
                            Some(&b',') => self.p += 1,
                            Some(&b']') => {
                                self.p += 1;
                                return Ok(());
                            }
                            _ => return Err("expected ',' or ']'".into()),
                        }
                    }
                }
                b'"' => self.parse_str(),
                b't' => self.lit(b"true"),
                b'f' => self.lit(b"false"),
                b'n' => self.lit(b"null"),
                b'-' | b'0'..=b'9' => {
                    if self.b[self.p] == b'-' {
                        self.p += 1;
                    }
                    let start = self.p;
                    while self.p < self.b.len() && self.b[self.p].is_ascii_digit() {
                        self.p += 1;
                    }
                    if self.p == start {
                        return Err("bad number".into());
                    }
                    Ok(())
                }
                _ => Err(format!("unexpected byte {c}")),
            }
        }
        fn lit(&mut self, expected: &[u8]) -> Result<(), String> {
            if self.b.get(self.p..self.p + expected.len()) == Some(expected) {
                self.p += expected.len();
                Ok(())
            } else {
                Err("bad literal".into())
            }
        }
        fn parse_str(&mut self) -> Result<(), String> {
            if self.b.get(self.p) != Some(&b'"') {
                return Err("expected '\"'".into());
            }
            self.p += 1;
            while self.p < self.b.len() {
                let c = self.b[self.p];
                if c == b'"' {
                    self.p += 1;
                    return Ok(());
                }
                if c < 0x20 {
                    return Err(format!("unescaped control byte 0x{c:02x}"));
                }
                if c == b'\\' {
                    self.p += 1;
                    let esc = *self.b.get(self.p).ok_or("dangling escape")?;
                    if esc == b'u' {
                        let hex = self.b.get(self.p + 1..self.p + 5).ok_or("short \\u")?;
                        if !hex.iter().all(|x| x.is_ascii_hexdigit()) {
                            return Err("bad \\u hex".into());
                        }
                        self.p += 5;
                    } else if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
                    {
                        self.p += 1;
                    } else {
                        return Err(format!("bad escape \\{}", esc as char));
                    }
                } else {
                    self.p += 1;
                }
            }
            Err("unterminated string".into())
        }
    }
    let mut v = V {
        b: input.as_bytes(),
        p: 0,
    };
    v.parse_val(0)?;
    v.ws();
    if v.p != v.b.len() {
        return Err("trailing JSON bytes".into());
    }
    Ok(())
}

#[test]
fn fuzz_adversarial_coff64_and_archive_envelopes_600_cases() {
    let mut rng = Xorshift64::new(0xC0FF_64A8_7001_0001);
    let amd64 = build_coff64_seed(
        IMAGE_FILE_MACHINE_AMD64,
        &[0xC5, 0xFD, 0xFE, 0xC1, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
    );
    let arm64 = build_coff64_seed(
        IMAGE_FILE_MACHINE_ARM64,
        &[
            0x20, 0x00, 0xA2, 0x04, 0x20, 0x48, 0x28, 0x4E, 0xC0, 0x03, 0x5F, 0xD6,
        ],
    );

    let mut lib_gnu = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut lib_gnu, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut lib_gnu, "//", b"deep/dir/amd64_kernel.obj/\n");
    push_ar_member(&mut lib_gnu, "/0", &amd64);

    let mut lib_bsd = Vec::from(*ARCHIVE_MAGIC);
    let mut bsd_mem = b"arm64_long_coff_obj.obj\0".to_vec();
    bsd_mem.extend_from_slice(&arm64);
    push_ar_member(&mut lib_bsd, "#1/24", &bsd_mem);

    let mut thin_lib = Vec::from(*THIN_ARCHIVE_MAGIC);
    push_ar_member(&mut thin_lib, "//", b"a/b.obj/\n");
    let mut thdr = [b' '; 60];
    thdr[0..2].copy_from_slice(b"/0");
    thdr[48..50].copy_from_slice(b"64");
    thdr[58..60].copy_from_slice(b"\x60\n");
    thin_lib.extend_from_slice(&thdr);

    let opts = AuditOptions::default();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for case in 0..600usize {
        let data = match case {
            0 => amd64.clone(),
            1 => arm64.clone(),
            2 => lib_gnu.clone(),
            3 => lib_bsd.clone(),
            _ if case % 5 == 0 => mutate_bytes(&amd64, &mut rng),
            _ if case % 5 == 1 => mutate_bytes(&arm64, &mut rng),
            _ if case % 5 == 2 => mutate_bytes(&lib_gnu, &mut rng),
            _ if case % 5 == 3 => mutate_bytes(&lib_bsd, &mut rng),
            _ => mutate_bytes(&thin_lib, &mut rng),
        };
        let _ = is_coff64_object(&data);
        let _ = parse_coff64_object(&data);
        let _ = Archive::parse(&data);
        let _ = ThinArchive::parse(&data);
        let _ = audit_input_matrix_multi("fuzz.lib", &data, &opts);
        match audit_input_multi("fuzz.lib", &data, &opts) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }
    assert!(ok_count > 0 && err_count > 0);
}

#[test]
fn fuzz_adversarial_riscv64_decoder_and_elf_stream_600_cases() {
    let mut rng = Xorshift64::new(0x5256_64F4_7002_0002);
    let mut buf = [0u8; 32];

    let build_rv_elf = |code: &[u8]| -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        let text_off = elf.len() as u64;
        elf.extend_from_slice(code);
        let shstr_off = elf.len() as u64;
        let shstr = b"\0.text\0.shstrtab\0";
        elf.extend_from_slice(shstr);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let shoff = elf.len() as u64;
        let push_sh = |out: &mut Vec<u8>, name: u32, ty: u32, flags: u64, off: u64, sz: u64| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[8..16].copy_from_slice(&flags.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sh);
        };
        push_sh(&mut elf, 0, 0, 0, 0, 0);
        push_sh(&mut elf, 1, 1, 0x6, text_off, code.len() as u64);
        push_sh(&mut elf, 7, 3, 0, shstr_off, shstr.len() as u64);
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&243u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[40..48].copy_from_slice(&shoff.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&2u16.to_le_bytes());
        elf
    };

    let opts = AuditOptions::default();

    for case in 0..600usize {
        let len = 1 + rng.next_usize(32);
        let slice = &mut buf[..len];
        rng.fill_bytes(slice);

        // Bias toward boundary opcodes (16-bit RVC/Zcb, 32-bit extension opcodes, 48/64/80-bit markers)
        match case % 6 {
            0 => slice[0] &= 0xFC,                    // Q00 16-bit RVC
            1 => slice[0] = (slice[0] & 0xFC) | 0x01, // Q01 16-bit RVC
            2 => slice[0] = (slice[0] & 0xFC) | 0x02, // Q10 16-bit RVC
            3 => {
                let ext = [
                    0x07, 0x13, 0x1B, 0x27, 0x33, 0x3B, 0x43, 0x47, 0x4B, 0x4F, 0x53, 0x57,
                ];
                slice[0] = (slice[0] & 0x80) | ext[rng.next_usize(ext.len())];
            }
            4 => slice[0] |= 0x1F, // 48/64/80-bit variable length encodings
            _ => {}
        }

        // Verify linear decode_one_riscv64 stream matches end-to-end fast-path analyzer counts
        let mut expected_counts: BTreeMap<IsaFeature, u64> = BTreeMap::new();
        let mut pos = 0usize;
        while pos < slice.len() {
            let decoded = decode_one_riscv64(&slice[pos..]);
            assert!(decoded.len >= 1 && (decoded.len as usize) <= slice.len() - pos);
            assert_eq!(decoded.feature.arch(), TargetArch::RiscV64);
            if !decoded.invalid {
                *expected_counts.entry(decoded.feature).or_insert(0) += 1;
            }
            pos += decoded.len as usize;
        }

        let elf = build_rv_elf(slice);
        let reports = audit_input_multi("fuzz_rv64.elf", &elf, &opts).expect("audit rv64");
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].feature_counts, expected_counts,
            "case {case}: analyzer fast-path diverged from decode_one_riscv64 on {slice:02x?}"
        );
    }
}

#[test]
fn fuzz_hostile_matrix_csv_json_and_html_escaping_400_cases() {
    let mut rng = Xorshift64::new(0xCA5E_C570_7003_0003);
    const HOSTILE_FRAGS: &[&str] = &[
        ",",
        "\"",
        "\"\"",
        "\n",
        "\r\n",
        "\t",
        "\\",
        "<script>alert(1)</script>",
        "&amp;",
        "'",
        "\x01",
        "\x1f",
        "€",
        "🦀",
        "path/with,comma",
        "a\"b,c\nd",
        "|",
        "`",
    ];

    let arches = [TargetArch::X86_64, TargetArch::AArch64, TargetArch::RiscV64];
    let themes = [HtmlTheme::Auto, HtmlTheme::Dark, HtmlTheme::Light];

    for case in 0..400usize {
        let mut path = String::new();
        let frags = 1 + rng.next_usize(6);
        for _ in 0..frags {
            path.push_str(HOSTILE_FRAGS[rng.next_usize(HOSTILE_FRAGS.len())]);
        }

        let mut custom_id = String::from("p_");
        for _ in 0..(1 + rng.next_usize(3)) {
            custom_id.push_str(HOSTILE_FRAGS[rng.next_usize(HOSTILE_FRAGS.len())]);
        }

        let arch = arches[case % arches.len()];
        let blocker_feat = match arch {
            TargetArch::X86_64 => IsaFeature::Avx2,
            TargetArch::AArch64 => IsaFeature::ArmSve,
            TargetArch::RiscV64 => IsaFeature::RiscvV,
        };

        let mut eff = BTreeMap::new();
        eff.insert(blocker_feat, 1 + (rng.next_u32() % 50) as u64);

        let mut blocking = BTreeMap::new();
        blocking.insert(blocker_feat, eff[&blocker_feat]);

        let report = MatrixReport {
            entries: vec![MatrixEntry {
                path: path.clone(),
                arch,
                total_instructions: 100,
                total_bytes_scanned: 400,
                members_scanned: Vec::new(),
                effective_features: eff,
                suppressed_instructions: (case % 3) as u64,
                minimum_profile: None,
                cells: vec![
                    MatrixCell {
                        profile_id: "baseline-tier".to_string(),
                        is_custom: false,
                        compatible: false,
                        blocking_features: blocking,
                        blocking_instructions: 1,
                    },
                    MatrixCell {
                        profile_id: custom_id.clone(),
                        is_custom: true,
                        compatible: true,
                        blocking_features: BTreeMap::new(),
                        blocking_instructions: 0,
                    },
                ],
            }],
            skipped_non_elf: 0,
        };

        // 1. Strict RFC 4180 CSV round-trip
        let csv = render_matrix_csv(&report);
        let parsed_rows = parse_csv_strict(&csv)
            .unwrap_or_else(|e| panic!("case {case}: invalid CSV ({e}):\n{csv}"));
        assert_eq!(parsed_rows.len(), 2, "case {case}: expected header + 1 row");
        assert_eq!(parsed_rows[0].len(), 7);
        assert_eq!(parsed_rows[1].len(), 7);
        assert_eq!(
            parsed_rows[0][6], custom_id,
            "case {case}: CSV header round-trip"
        );
        assert_eq!(parsed_rows[1][0], path, "case {case}: CSV path round-trip");
        assert_eq!(parsed_rows[1][6], "PASS");

        // 2. Strict RFC 8259 JSON validation
        let json = render_matrix_json(&report);
        validate_rfc8259_json(&json)
            .unwrap_or_else(|e| panic!("case {case}: invalid JSON ({e}):\n{json}"));

        // 3. HTML XSS safety check (zero raw <script> tags)
        let html = render_matrix_html(&report, themes[case % themes.len()]);
        assert!(
            !html.contains("<script"),
            "case {case}: unescaped <script tag in matrix HTML"
        );
    }
}
