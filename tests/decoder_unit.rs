use isa_audit::decoder::decode_one;
use isa_audit::isa::IsaFeature;

#[test]
fn decodes_baseline_x86_64_instructions_with_exact_lengths() {
    // push rbp (55)
    let d = decode_one(&[0x55]);
    assert!(!d.invalid);
    assert_eq!(d.len, 1);
    assert_eq!(d.feature, IsaFeature::Baseline);

    // mov rbp, rsp (48 89 e5)
    let d = decode_one(&[0x48, 0x89, 0xe5]);
    assert!(!d.invalid);
    assert_eq!(d.len, 3);
    assert_eq!(d.feature, IsaFeature::Baseline);

    // movabs rax, 0x1122334455667788 (48 b8 + 8-byte imm64 = 10 bytes)
    let d = decode_one(&[0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    assert!(!d.invalid);
    assert_eq!(d.len, 10);
    assert_eq!(d.feature, IsaFeature::Baseline);

    // mov eax, 0x12345678 (b8 + 4-byte imm32 = 5 bytes)
    let d = decode_one(&[0xb8, 0x78, 0x56, 0x34, 0x12]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);

    // mov ax, 0x1234 (66 b8 + 2-byte imm16 = 4 bytes)
    let d = decode_one(&[0x66, 0xb8, 0x34, 0x12]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);

    // endbr64 (f3 0f 1e fa = 4 bytes)
    let d = decode_one(&[0xf3, 0x0f, 0x1e, 0xfa]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Baseline);

    // test eax, 0xdeadbeef (f7 c0 ef be ad de = 6 bytes, Group 3 reg=0 has imm32)
    let d = decode_one(&[0xf7, 0xc0, 0xef, 0xbe, 0xad, 0xde]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);

    // not eax (f7 d0 = 2 bytes, Group 3 reg=2 has NO imm)
    let d = decode_one(&[0xf7, 0xd0, 0x90, 0x90]);
    assert!(!d.invalid);
    assert_eq!(d.len, 2);

    // lea rax, [rip + 0x12345678] (48 8d 05 78 56 34 12 = 7 bytes)
    let d = decode_one(&[0x48, 0x8d, 0x05, 0x78, 0x56, 0x34, 0x12]);
    assert!(!d.invalid);
    assert_eq!(d.len, 7);

    // mov eax, [rsp + rcx*4 + 0x10] (8b 44 8c 10 = 4 bytes: op + modrm + sib + disp8)
    let d = decode_one(&[0x8b, 0x44, 0x8c, 0x10]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
}

#[test]
fn decodes_avx_fma3_avx2_bmi_and_vzeroupper() {
    // vzeroupper (c5 f8 77 = 3 bytes, NO ModRM!) followed by ret (c3)
    let stream = [0xc5, 0xf8, 0x77, 0xc3];
    let d1 = decode_one(&stream);
    assert!(!d1.invalid);
    assert_eq!(d1.len, 3);
    assert_eq!(d1.feature, IsaFeature::Avx);
    assert_eq!(d1.mnemonic, "vzeroupper");
    let d2 = decode_one(&stream[d1.len as usize..]);
    assert!(!d2.invalid);
    assert_eq!(d2.len, 1);
    assert_eq!(d2.feature, IsaFeature::Baseline);

    // vaddps ymm0, ymm1, ymm2 (c5 f4 58 c2 = 4 bytes) -> AVX
    let d = decode_one(&[0xc5, 0xf4, 0x58, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Avx);

    // vfmadd213ps ymm0, ymm1, ymm2 (c4 e2 75 a8 c2 = 5 bytes) -> FMA3
    let d = decode_one(&[0xc4, 0xe2, 0x75, 0xa8, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Fma3);
    assert_eq!(d.mnemonic, "vfmadd");

    // vfnmadd231sd xmm0, xmm1, [rip+0x10] (c4 e2 f1 bd 05 10 00 00 00 = 9 bytes) -> FMA3
    let d = decode_one(&[0xc4, 0xe2, 0xf1, 0xbd, 0x05, 0x10, 0x00, 0x00, 0x00]);
    assert!(!d.invalid);
    assert_eq!(d.len, 9);
    assert_eq!(d.feature, IsaFeature::Fma3);
    assert_eq!(d.mnemonic, "vfnmadd");

    // vpaddd ymm0, ymm1, ymm2 (c5 f5 fe c2 = 4 bytes, L=1 pp=1 0F FE) -> AVX2
    let d = decode_one(&[0xc5, 0xf5, 0xfe, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Avx2);

    // vpermq ymm0, ymm1, 0x1b (c4 e3 fd 00 c1 1b = 6 bytes, 0F3A imm8) -> AVX2
    let d = decode_one(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Avx2);
    assert_eq!(d.mnemonic, "vpermq");

    // andn eax, ecx, edx (c4 e2 70 f2 c2 = 5 bytes) -> BMI1
    let d = decode_one(&[0xc4, 0xe2, 0x70, 0xf2, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Bmi1);

    // pext rax, rcx, rdx (c4 e2 f2 f5 c2 = 5 bytes) -> BMI2
    let d = decode_one(&[0xc4, 0xe2, 0xf2, 0xf5, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Bmi2);

    // rorx rax, rcx, 7 (c4 e3 fb f0 c1 07 = 6 bytes) -> BMI2
    let d = decode_one(&[0xc4, 0xe3, 0xfb, 0xf0, 0xc1, 0x07]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Bmi2);
}

#[test]
fn decodes_sse_lineage_and_avx512() {
    // popcnt eax, ecx (f3 0f b8 c1 = 4 bytes)
    let d = decode_one(&[0xf3, 0x0f, 0xb8, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Popcnt);

    // tzcnt eax, eax (f3 0f bc c0 = 4 bytes) executes as `rep bsf` on pre-BMI1 CPUs (no SIGILL)
    let d = decode_one(&[0xf3, 0x0f, 0xbc, 0xc0]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Baseline);
    assert_eq!(d.mnemonic, "tzcnt/rep-bsf");

    // pshufb xmm0, xmm1 (66 0f 38 00 c1 = 5 bytes) -> SSSE3
    let d = decode_one(&[0x66, 0x0f, 0x38, 0x00, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Ssse3);

    // pmulld xmm0, xmm1 (66 0f 38 40 c1 = 5 bytes) -> SSE4.1
    let d = decode_one(&[0x66, 0x0f, 0x38, 0x40, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Sse41);

    // crc32 eax, ecx (f2 0f 38 f1 c1 = 5 bytes) -> SSE4.2
    let d = decode_one(&[0xf2, 0x0f, 0x38, 0xf1, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Sse42);

    // aesenc xmm0, xmm1 (66 0f 38 dc c1 = 5 bytes) -> AES-NI
    let d = decode_one(&[0x66, 0x0f, 0x38, 0xdc, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Aes);

    // vaddps zmm0, zmm1, zmm2 (62 f1 74 48 58 c2 = 6 bytes, EVEX L'L=10) -> AVX-512F
    let d = decode_one(&[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Avx512F);

    // vaddps xmm0, xmm1, xmm2 via EVEX (62 f1 74 08 58 c2 = 6 bytes, EVEX L'L=00) -> AVX-512VL
    let d = decode_one(&[0x62, 0xf1, 0x74, 0x08, 0x58, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Avx512Vl);
}

#[test]
fn rejects_malformed_vex_evex_and_truncated_sequences_without_panicking() {
    // Empty input
    assert_eq!(decode_one(&[]).len, 0);

    // Invalid VEX3 map = 0 (c4 e0 75 a8 c2) -> must NOT falsely report FMA3/AVX
    let d = decode_one(&[0xc4, 0xe0, 0x75, 0xa8, 0xc2]);
    assert!(d.invalid);
    assert_eq!(d.len, 1);

    // Invalid EVEX with p1 bit2 == 0 (62 f1 70 48 58 c2) -> must reject
    let d = decode_one(&[0x62, 0xf1, 0x70, 0x48, 0x58, 0xc2]);
    assert!(d.invalid);
    assert_eq!(d.len, 1);

    // Prefix 0x66 followed by 0xC4 is illegal in x86-64 (cannot combine legacy 66 with VEX)
    let d = decode_one(&[0x66, 0xc4, 0xe2, 0x75, 0xa8, 0xc2]);
    assert!(d.invalid);
    assert_eq!(d.len, 1);

    // Truncated multi-byte instructions never panic or exceed slice bounds
    for len in 1..=5 {
        let sample = &[0xc4, 0xe2, 0x75, 0xa8, 0x05][..len];
        let d = decode_one(sample);
        assert!(d.len as usize <= sample.len());
    }
}

#[test]
fn decodes_sha_ni_vaes_and_vpclmulqdq() {
    // sha1nexte xmm0, xmm1 (0f 38 c8 c1 = 4 bytes) -> SHA
    let d = decode_one(&[0x0f, 0x38, 0xc8, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Sha);
    assert_eq!(d.mnemonic, "sha1nexte");

    // sha256rnds2 xmm0, xmm1 (0f 38 cb c1 = 4 bytes) -> SHA
    let d = decode_one(&[0x0f, 0x38, 0xcb, 0xc1]);
    assert!(!d.invalid);
    assert_eq!(d.len, 4);
    assert_eq!(d.feature, IsaFeature::Sha);
    assert_eq!(d.mnemonic, "sha256rnds2");

    // sha1rnds4 xmm0, xmm1, 0 (0f 3a cc c1 00 = 5 bytes) -> SHA
    let d = decode_one(&[0x0f, 0x3a, 0xcc, 0xc1, 0x00]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Sha);
    assert_eq!(d.mnemonic, "sha1rnds4");

    // 128-bit VEX vaesenc xmm0, xmm1, xmm2 (c4 e2 71 dc c2 = 5 bytes, L=0) -> AES-NI
    let d = decode_one(&[0xc4, 0xe2, 0x71, 0xdc, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Aes);

    // 256-bit VEX vaesenc ymm0, ymm1, ymm2 (c4 e2 75 dc c2 = 5 bytes, L=1) -> VAES
    let d = decode_one(&[0xc4, 0xe2, 0x75, 0xdc, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Vaes);
    assert_eq!(d.mnemonic, "vaes-256");

    // EVEX vaesenc zmm0, zmm1, zmm2 (62 f2 75 48 dc c2 = 6 bytes) -> VAES
    let d = decode_one(&[0x62, 0xf2, 0x75, 0x48, 0xdc, 0xc2]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Vaes);
    assert_eq!(d.mnemonic, "vaes-evex");

    // 128-bit VEX vpclmulqdq xmm0, xmm1, xmm2, 0 (c4 e3 71 44 c2 00 = 6 bytes, L=0) -> PCLMULQDQ
    let d = decode_one(&[0xc4, 0xe3, 0x71, 0x44, 0xc2, 0x00]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Pclmulqdq);

    // 256-bit VEX vpclmulqdq ymm0, ymm1, ymm2, 0 (c4 e3 75 44 c2 00 = 6 bytes, L=1) -> VPCLMULQDQ
    let d = decode_one(&[0xc4, 0xe3, 0x75, 0x44, 0xc2, 0x00]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Vpclmulqdq);
    assert_eq!(d.mnemonic, "vpclmulqdq-256");

    // EVEX vpclmulqdq zmm0, zmm1, zmm2, 0 (62 f3 75 48 44 c2 00 = 7 bytes) -> VPCLMULQDQ
    let d = decode_one(&[0x62, 0xf3, 0x75, 0x48, 0x44, 0xc2, 0x00]);
    assert!(!d.invalid);
    assert_eq!(d.len, 7);
    assert_eq!(d.feature, IsaFeature::Vpclmulqdq);
    assert_eq!(d.mnemonic, "vpclmulqdq-evex");
}

#[test]
fn decodes_vex_avx512_opmask_instructions() {
    let cases: &[(&str, &[u8], IsaFeature)] = &[
        // Map 1 kmov* (0x90..=0x93)
        (
            "kmovw k1, k2",
            &[0xc5, 0xf8, 0x90, 0xca],
            IsaFeature::Avx512F,
        ),
        (
            "kmovw [rax], k1",
            &[0xc5, 0xf8, 0x91, 0x08],
            IsaFeature::Avx512F,
        ),
        (
            "kmovw k1, eax",
            &[0xc5, 0xf8, 0x92, 0xc8],
            IsaFeature::Avx512F,
        ),
        (
            "kmovw eax, k1",
            &[0xc5, 0xf8, 0x93, 0xc1],
            IsaFeature::Avx512F,
        ),
        (
            "kmovb k1, k2",
            &[0xc5, 0xf9, 0x90, 0xca],
            IsaFeature::Avx512Dq,
        ),
        (
            "kmovb k1, eax",
            &[0xc5, 0xf9, 0x92, 0xc8],
            IsaFeature::Avx512Dq,
        ),
        (
            "kmovd k1, k2",
            &[0xc4, 0xe1, 0xf9, 0x90, 0xca],
            IsaFeature::Avx512Bw,
        ),
        (
            "kmovd k1, eax",
            &[0xc5, 0xfb, 0x92, 0xc8],
            IsaFeature::Avx512Bw,
        ),
        (
            "kmovd eax, k1",
            &[0xc5, 0xfb, 0x93, 0xc1],
            IsaFeature::Avx512Bw,
        ),
        (
            "kmovq k1, k2",
            &[0xc4, 0xe1, 0xf8, 0x90, 0xca],
            IsaFeature::Avx512Bw,
        ),
        (
            "kmovq k1, rax",
            &[0xc4, 0xe1, 0xfb, 0x92, 0xc8],
            IsaFeature::Avx512Bw,
        ),
        (
            "kmovq rax, k1",
            &[0xc4, 0xe1, 0xfb, 0x93, 0xc1],
            IsaFeature::Avx512Bw,
        ),
        // Map 1 bitwise / unpack / add / test (0x41..=0x4B, 0x98, 0x99)
        ("kandw", &[0xc5, 0xec, 0x41, 0xcb], IsaFeature::Avx512F),
        ("kandb", &[0xc5, 0xed, 0x41, 0xcb], IsaFeature::Avx512Dq),
        (
            "kandd",
            &[0xc4, 0xe1, 0xed, 0x41, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        (
            "kandq",
            &[0xc4, 0xe1, 0xec, 0x41, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        ("kandnw", &[0xc5, 0xec, 0x42, 0xcb], IsaFeature::Avx512F),
        ("knotw", &[0xc5, 0xf8, 0x44, 0xca], IsaFeature::Avx512F),
        ("knotb", &[0xc5, 0xf9, 0x44, 0xca], IsaFeature::Avx512Dq),
        (
            "knotq",
            &[0xc4, 0xe1, 0xf8, 0x44, 0xca],
            IsaFeature::Avx512Bw,
        ),
        ("korw", &[0xc5, 0xec, 0x45, 0xcb], IsaFeature::Avx512F),
        ("kxnorb", &[0xc5, 0xed, 0x46, 0xcb], IsaFeature::Avx512Dq),
        (
            "kxorq",
            &[0xc4, 0xe1, 0xec, 0x47, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        ("kaddw", &[0xc5, 0xec, 0x4a, 0xcb], IsaFeature::Avx512Dq),
        ("kaddb", &[0xc5, 0xed, 0x4a, 0xcb], IsaFeature::Avx512Dq),
        (
            "kaddd",
            &[0xc4, 0xe1, 0xed, 0x4a, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        (
            "kaddq",
            &[0xc4, 0xe1, 0xec, 0x4a, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        ("kunpckbw", &[0xc5, 0xed, 0x4b, 0xcb], IsaFeature::Avx512F),
        ("kunpckwd", &[0xc5, 0xec, 0x4b, 0xcb], IsaFeature::Avx512Bw),
        (
            "kunpckdq",
            &[0xc4, 0xe1, 0xec, 0x4b, 0xcb],
            IsaFeature::Avx512Bw,
        ),
        ("kortestw", &[0xc5, 0xf8, 0x98, 0xca], IsaFeature::Avx512F),
        ("kortestb", &[0xc5, 0xf9, 0x98, 0xca], IsaFeature::Avx512Dq),
        (
            "kortestq",
            &[0xc4, 0xe1, 0xf8, 0x98, 0xca],
            IsaFeature::Avx512Bw,
        ),
        ("ktestw", &[0xc5, 0xf8, 0x99, 0xca], IsaFeature::Avx512Dq),
        ("ktestb", &[0xc5, 0xf9, 0x99, 0xca], IsaFeature::Avx512Dq),
        (
            "ktestd",
            &[0xc4, 0xe1, 0xf9, 0x99, 0xca],
            IsaFeature::Avx512Bw,
        ),
        // Map 3 kshiftr*/kshiftl* (0x30..=0x33, imm8 = 1 byte)
        (
            "kshiftrw",
            &[0xc4, 0xe3, 0xf9, 0x30, 0xca, 0x03],
            IsaFeature::Avx512F,
        ),
        (
            "kshiftrb",
            &[0xc4, 0xe3, 0x79, 0x30, 0xca, 0x03],
            IsaFeature::Avx512Dq,
        ),
        (
            "kshiftrd",
            &[0xc4, 0xe3, 0x79, 0x31, 0xca, 0x03],
            IsaFeature::Avx512Bw,
        ),
        (
            "kshiftrq",
            &[0xc4, 0xe3, 0xf9, 0x31, 0xca, 0x03],
            IsaFeature::Avx512Bw,
        ),
        (
            "kshiftlw",
            &[0xc4, 0xe3, 0xf9, 0x32, 0xca, 0x03],
            IsaFeature::Avx512F,
        ),
        (
            "kshiftlb",
            &[0xc4, 0xe3, 0x79, 0x32, 0xca, 0x03],
            IsaFeature::Avx512Dq,
        ),
        (
            "kshiftld",
            &[0xc4, 0xe3, 0x79, 0x33, 0xca, 0x03],
            IsaFeature::Avx512Bw,
        ),
        (
            "kshiftlq",
            &[0xc4, 0xe3, 0xf9, 0x33, 0xca, 0x03],
            IsaFeature::Avx512Bw,
        ),
    ];

    for (name, raw, expected_feature) in cases {
        let mut buf = raw.to_vec();
        buf.push(0xc3); // trailing ret ensures exact decoded length
        let d = decode_one(&buf);
        assert!(!d.invalid, "{name} decoded as invalid");
        assert_eq!(d.len as usize, raw.len(), "{name} wrong length");
        assert_eq!(d.feature, *expected_feature, "{name} wrong feature");
        let next = decode_one(&buf[d.len as usize..]);
        assert!(!next.invalid && next.len == 1, "{name} corrupted next insn");
    }
}

#[test]
fn decodes_256bit_avx2_shuffles_and_blendvb() {
    // 256-bit vpshufhw / vpshuflw / vpblendvb require AVX2; 128-bit forms are AVX.
    let d = decode_one(&[0xc5, 0xfe, 0x70, 0xc1, 0x1b]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Avx2);
    assert_eq!(d.mnemonic, "vpshufhw");

    let d = decode_one(&[0xc5, 0xfa, 0x70, 0xc1, 0x1b]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Avx);

    let d = decode_one(&[0xc5, 0xff, 0x70, 0xc1, 0x1b]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Avx2);
    assert_eq!(d.mnemonic, "vpshuflw");

    let d = decode_one(&[0xc5, 0xfb, 0x70, 0xc1, 0x1b]);
    assert!(!d.invalid);
    assert_eq!(d.len, 5);
    assert_eq!(d.feature, IsaFeature::Avx);

    let d = decode_one(&[0xc4, 0xe3, 0x75, 0x4c, 0xc2, 0x30]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Avx2);
    assert_eq!(d.mnemonic, "vpblendvb");

    let d = decode_one(&[0xc4, 0xe3, 0x71, 0x4c, 0xc2, 0x30]);
    assert!(!d.invalid);
    assert_eq!(d.len, 6);
    assert_eq!(d.feature, IsaFeature::Avx);
}

#[test]
fn decodes_evex_scalar_fp_bw_and_map5_imm8() {
    let cases: &[(&str, &[u8], IsaFeature)] = &[
        // EVEX scalar FP ops must classify as Avx512F, not Avx512Vl
        (
            "vaddss xmm{k1}",
            &[0x62, 0xf1, 0x76, 0x09, 0x58, 0xc2],
            IsaFeature::Avx512F,
        ),
        (
            "vaddsd xmm{k1}",
            &[0x62, 0xf1, 0xf7, 0x09, 0x58, 0xc2],
            IsaFeature::Avx512F,
        ),
        (
            "vaddss {rd-sae}",
            &[0x62, 0xf1, 0x76, 0x38, 0x58, 0xc2],
            IsaFeature::Avx512F,
        ),
        (
            "vaddps zmm {rd-sae}",
            &[0x62, 0xf1, 0x74, 0x38, 0x58, 0xc2],
            IsaFeature::Avx512F,
        ),
        (
            "vcmpss k1, xmm",
            &[0x62, 0xf1, 0x76, 0x08, 0xc2, 0xca, 0x00],
            IsaFeature::Avx512F,
        ),
        (
            "vfmadd213ss xmm{k1}",
            &[0x62, 0xf2, 0x75, 0x09, 0xa9, 0xc2],
            IsaFeature::Avx512F,
        ),
        // 128-bit vector EVEX ops with pp=2/3 still require Avx512Vl
        (
            "vmovdqu32 xmm{k1}",
            &[0x62, 0xf1, 0x7e, 0x09, 0x6f, 0xc1],
            IsaFeature::Avx512Vl,
        ),
        // 512-bit byte/word EVEX map-1 and map-3 ops -> Avx512Bw
        (
            "vpaddb zmm",
            &[0x62, 0xf1, 0x75, 0x48, 0xfc, 0xc2],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpaddw zmm",
            &[0x62, 0xf1, 0x75, 0x48, 0xfd, 0xc2],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpsubb zmm",
            &[0x62, 0xf1, 0x75, 0x48, 0xf8, 0xc2],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpsubw zmm",
            &[0x62, 0xf1, 0x75, 0x48, 0xf9, 0xc2],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpcmpeqb zmm (map1)",
            &[0x62, 0xf1, 0x75, 0x48, 0x74, 0xca],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpcmpeqw zmm (map1)",
            &[0x62, 0xf1, 0x75, 0x48, 0x75, 0xca],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpcmpb zmm (map3)",
            &[0x62, 0xf3, 0x7d, 0x48, 0x3f, 0xd9, 0x00],
            IsaFeature::Avx512Bw,
        ),
        (
            "vmovdqu8 zmm",
            &[0x62, 0xf1, 0x7f, 0x48, 0x6f, 0xc1],
            IsaFeature::Avx512Bw,
        ),
        (
            "vmovdqu16 zmm",
            &[0x62, 0xf1, 0xff, 0x48, 0x6f, 0xc1],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpshufhw zmm",
            &[0x62, 0xf1, 0x7e, 0x48, 0x70, 0xc1, 0x03],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpshuflw zmm",
            &[0x62, 0xf1, 0x7f, 0x48, 0x70, 0xc1, 0x03],
            IsaFeature::Avx512Bw,
        ),
        (
            "vpsrldq zmm",
            &[0x62, 0xf1, 0x7d, 0x48, 0x73, 0xd9, 0x03],
            IsaFeature::Avx512Bw,
        ),
        // 512-bit dword/qword EVEX ops stay Avx512F
        (
            "vpsrlq zmm",
            &[0x62, 0xf1, 0xfd, 0x48, 0x73, 0xd1, 0x03],
            IsaFeature::Avx512F,
        ),
        (
            "vmovdqu64 zmm",
            &[0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x0e],
            IsaFeature::Avx512F,
        ),
        // FP16 compare (map 3 0xC2) and EVEX map 5 0xC2 both consume imm8 and classify as Avx512Fp16
        (
            "vcmpph zmm (map3)",
            &[0x62, 0xf3, 0x74, 0x48, 0xc2, 0xca, 0x00],
            IsaFeature::Avx512Fp16,
        ),
        (
            "vcmpsh xmm (map3)",
            &[0x62, 0xf3, 0x76, 0x08, 0xc2, 0xca, 0x00],
            IsaFeature::Avx512Fp16,
        ),
        (
            "evex map5 0xC2",
            &[0x62, 0xf5, 0x74, 0x48, 0xc2, 0xca, 0x00],
            IsaFeature::Avx512Fp16,
        ),
    ];

    for (name, raw, expected_feature) in cases {
        let mut buf = raw.to_vec();
        buf.push(0xc3);
        let d = decode_one(&buf);
        assert!(!d.invalid, "{name} decoded as invalid");
        assert_eq!(d.len as usize, raw.len(), "{name} wrong length");
        assert_eq!(d.feature, *expected_feature, "{name} wrong feature");
        let next = decode_one(&buf[d.len as usize..]);
        assert!(
            !next.invalid && next.len == 1,
            "{name} misaligned next insn"
        );
    }
}

#[test]
fn tightens_movbe_crc32_and_adx_prefix_checks() {
    // Valid movbe (memory operand, no F2/F3)
    let d = decode_one(&[0x0f, 0x38, 0xf0, 0x07]);
    assert!(!d.invalid && d.len == 4 && d.feature == IsaFeature::Movbe);

    let d = decode_one(&[0x66, 0x0f, 0x38, 0xf1, 0x07]);
    assert!(!d.invalid && d.len == 5 && d.feature == IsaFeature::Movbe);

    // Invalid prefix (F3) or register-only ModRM must NOT classify as Movbe
    let d = decode_one(&[0xf3, 0x0f, 0x38, 0xf0, 0x07]);
    assert_ne!(d.feature, IsaFeature::Movbe);
    let d = decode_one(&[0x0f, 0x38, 0xf0, 0xc1]);
    assert_ne!(d.feature, IsaFeature::Movbe);

    // Valid crc32 with F2 and 66 F2
    let d = decode_one(&[0x66, 0xf2, 0x0f, 0x38, 0xf1, 0xc1]);
    assert!(!d.invalid && d.len == 6 && d.feature == IsaFeature::Sse42);

    // Valid adcx (66 only) and adox (F3 only)
    let d = decode_one(&[0x66, 0x48, 0x0f, 0x38, 0xf6, 0xc1]);
    assert!(!d.invalid && d.len == 6 && d.feature == IsaFeature::Adx && d.mnemonic == "adcx");

    let d = decode_one(&[0xf3, 0x48, 0x0f, 0x38, 0xf6, 0xc1]);
    assert!(!d.invalid && d.len == 6 && d.feature == IsaFeature::Adx && d.mnemonic == "adox");

    // Conflicting prefixes or NP (wrssd) must NOT classify as Adx
    let d = decode_one(&[0x66, 0xf2, 0x0f, 0x38, 0xf6, 0xc1]);
    assert_ne!(d.feature, IsaFeature::Adx);
    let d = decode_one(&[0x66, 0xf3, 0x0f, 0x38, 0xf6, 0xc1]);
    assert_ne!(d.feature, IsaFeature::Adx);
    let d = decode_one(&[0x0f, 0x38, 0xf6, 0x07]);
    assert_ne!(d.feature, IsaFeature::Adx);
}

#[test]
fn decodes_rdrand_rdseed_rdpid_and_avx_vnni() {
    use isa_audit::isa::TargetProfile;
    use std::str::FromStr;

    let cases: &[(&str, &[u8], IsaFeature, &str)] = &[
        // RDRAND (0F C7 /6, mod == 3, no F2/F3)
        (
            "rdrand ax",
            &[0x66, 0x0f, 0xc7, 0xf0],
            IsaFeature::Rdrand,
            "rdrand",
        ),
        (
            "rdrand eax",
            &[0x0f, 0xc7, 0xf0],
            IsaFeature::Rdrand,
            "rdrand",
        ),
        (
            "rdrand rax",
            &[0x48, 0x0f, 0xc7, 0xf0],
            IsaFeature::Rdrand,
            "rdrand",
        ),
        (
            "rdrand r8",
            &[0x49, 0x0f, 0xc7, 0xf0],
            IsaFeature::Rdrand,
            "rdrand",
        ),
        // RDSEED (0F C7 /7, mod == 3, no F2/F3)
        (
            "rdseed ax",
            &[0x66, 0x0f, 0xc7, 0xf8],
            IsaFeature::Rdseed,
            "rdseed",
        ),
        (
            "rdseed eax",
            &[0x0f, 0xc7, 0xf8],
            IsaFeature::Rdseed,
            "rdseed",
        ),
        (
            "rdseed rax",
            &[0x48, 0x0f, 0xc7, 0xf8],
            IsaFeature::Rdseed,
            "rdseed",
        ),
        (
            "rdseed r8",
            &[0x49, 0x0f, 0xc7, 0xf8],
            IsaFeature::Rdseed,
            "rdseed",
        ),
        // RDPID (F3 0F C7 /7, mod == 3)
        (
            "rdpid rax",
            &[0xf3, 0x0f, 0xc7, 0xf8],
            IsaFeature::Rdpid,
            "rdpid",
        ),
        (
            "rdpid r8",
            &[0xf3, 0x41, 0x0f, 0xc7, 0xf8],
            IsaFeature::Rdpid,
            "rdpid",
        ),
        // Negative controls on 0F C7: mod != 3 (cmpxchg8b/16b, VMX) and F3 /6 (senduipi)
        (
            "cmpxchg8b [rdi]",
            &[0x0f, 0xc7, 0x0f],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "cmpxchg16b [rdi]",
            &[0x48, 0x0f, 0xc7, 0x0f],
            IsaFeature::Cmpxchg16b,
            "cmpxchg16b",
        ),
        (
            "vmptrld [rdi]",
            &[0x0f, 0xc7, 0x37],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "vmclear [rdi]",
            &[0x66, 0x0f, 0xc7, 0x37],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "vmxon [rdi]",
            &[0xf3, 0x0f, 0xc7, 0x37],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "vmptrst [rdi]",
            &[0x0f, 0xc7, 0x3f],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "senduipi rax",
            &[0xf3, 0x0f, 0xc7, 0xf0],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "invalid f2 0f c7 /6",
            &[0xf2, 0x0f, 0xc7, 0xf0],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "invalid f2 0f c7 /7",
            &[0xf2, 0x0f, 0xc7, 0xf8],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        // AVX-VNNI: VEX.66.0F38.W0 50..=53 (128-bit and 256-bit)
        (
            "vpdpbusd xmm",
            &[0xc4, 0xe2, 0x71, 0x50, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusd ymm",
            &[0xc4, 0xe2, 0x75, 0x50, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusd ymm mem",
            &[0xc4, 0xe2, 0x75, 0x50, 0x07],
            IsaFeature::AvxVnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusds xmm",
            &[0xc4, 0xe2, 0x71, 0x51, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpbusds",
        ),
        (
            "vpdpbusds ymm",
            &[0xc4, 0xe2, 0x75, 0x51, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpbusds",
        ),
        (
            "vpdpwssd xmm",
            &[0xc4, 0xe2, 0x71, 0x52, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpwssd",
        ),
        (
            "vpdpwssd ymm",
            &[0xc4, 0xe2, 0x75, 0x52, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpwssd",
        ),
        (
            "vpdpwssds xmm",
            &[0xc4, 0xe2, 0x71, 0x53, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpwssds",
        ),
        (
            "vpdpwssds ymm",
            &[0xc4, 0xe2, 0x75, 0x53, 0xc2],
            IsaFeature::AvxVnni,
            "vpdpwssds",
        ),
    ];

    for (name, raw, expected_feature, expected_mnemonic) in cases {
        let mut buf = raw.to_vec();
        buf.push(0xc3);
        let d = decode_one(&buf);
        assert!(!d.invalid, "{name} decoded as invalid");
        assert_eq!(d.len as usize, raw.len(), "{name} wrong length");
        assert_eq!(d.feature, *expected_feature, "{name} wrong feature");
        assert_eq!(d.mnemonic, *expected_mnemonic, "{name} wrong mnemonic");
        let next = decode_one(&buf[d.len as usize..]);
        assert!(
            !next.invalid && next.len == 1,
            "{name} misaligned next insn"
        );
    }

    // Verify FromStr aliases and psABI profile boundaries (outside x86-64-v1..v4)
    assert_eq!(IsaFeature::from_str("rdrand").unwrap(), IsaFeature::Rdrand);
    assert_eq!(IsaFeature::from_str("rdrnd").unwrap(), IsaFeature::Rdrand);
    assert_eq!(IsaFeature::from_str("rdseed").unwrap(), IsaFeature::Rdseed);
    assert_eq!(IsaFeature::from_str("rdpid").unwrap(), IsaFeature::Rdpid);
    assert_eq!(
        IsaFeature::from_str("avxvnni").unwrap(),
        IsaFeature::AvxVnni
    );
    assert_eq!(
        IsaFeature::from_str("avx-vnni").unwrap(),
        IsaFeature::AvxVnni
    );
    assert_eq!(
        IsaFeature::from_str("avx_vnni").unwrap(),
        IsaFeature::AvxVnni
    );

    let v4_forbidden = TargetProfile::X86_64V4.forbidden_features();
    for feat in [
        IsaFeature::Rdrand,
        IsaFeature::Rdseed,
        IsaFeature::Rdpid,
        IsaFeature::AvxVnni,
    ] {
        assert!(
            v4_forbidden.contains(&feat),
            "{feat} should be outside x86-64-v4"
        );
    }
}

#[test]
fn decodes_gfni_and_post_v4_avx512_extensions() {
    let cases: &[(&str, &[u8], IsaFeature, &str)] = &[
        // GFNI: legacy SSE encodings
        (
            "gf2p8mulb xmm",
            &[0x66, 0x0f, 0x38, 0xcf, 0xc1],
            IsaFeature::Gfni,
            "gf2p8mulb",
        ),
        (
            "gf2p8affineqb xmm",
            &[0x66, 0x0f, 0x3a, 0xce, 0xc1, 0x01],
            IsaFeature::Gfni,
            "gf2p8affineqb",
        ),
        (
            "gf2p8affineinvqb xmm",
            &[0x66, 0x0f, 0x3a, 0xcf, 0xc1, 0x01],
            IsaFeature::Gfni,
            "gf2p8affineinvqb",
        ),
        // GFNI negative control: missing 66 prefix must not classify as GFNI
        (
            "no-66 0f 38 cf",
            &[0x0f, 0x38, 0xcf, 0xc1],
            IsaFeature::Baseline,
            "x86-0f38",
        ),
        // GFNI: VEX 128-bit and 256-bit
        (
            "vgf2p8mulb xmm (VEX)",
            &[0xc4, 0xe2, 0x71, 0xcf, 0xc2],
            IsaFeature::Gfni,
            "vgf2p8mulb",
        ),
        (
            "vgf2p8mulb ymm (VEX)",
            &[0xc4, 0xe2, 0x75, 0xcf, 0xc2],
            IsaFeature::Gfni,
            "vgf2p8mulb",
        ),
        (
            "vgf2p8affineqb xmm (VEX)",
            &[0xc4, 0xe3, 0xf1, 0xce, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineqb",
        ),
        (
            "vgf2p8affineqb ymm (VEX)",
            &[0xc4, 0xe3, 0xf5, 0xce, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineqb",
        ),
        (
            "vgf2p8affineinvqb xmm (VEX)",
            &[0xc4, 0xe3, 0xf1, 0xcf, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineinvqb",
        ),
        (
            "vgf2p8affineinvqb ymm (VEX)",
            &[0xc4, 0xe3, 0xf5, 0xcf, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineinvqb",
        ),
        // GFNI: EVEX 128-bit and 512-bit
        (
            "vgf2p8mulb xmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x08, 0xcf, 0xc2],
            IsaFeature::Gfni,
            "vgf2p8mulb",
        ),
        (
            "vgf2p8mulb zmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x48, 0xcf, 0xc2],
            IsaFeature::Gfni,
            "vgf2p8mulb",
        ),
        (
            "vgf2p8affineqb xmm (EVEX)",
            &[0x62, 0xf3, 0xf5, 0x08, 0xce, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineqb",
        ),
        (
            "vgf2p8affineqb zmm (EVEX)",
            &[0x62, 0xf3, 0xf5, 0x48, 0xce, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineqb",
        ),
        (
            "vgf2p8affineinvqb xmm (EVEX)",
            &[0x62, 0xf3, 0xf5, 0x08, 0xcf, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineinvqb",
        ),
        (
            "vgf2p8affineinvqb zmm (EVEX)",
            &[0x62, 0xf3, 0xf5, 0x48, 0xcf, 0xc2, 0x01],
            IsaFeature::Gfni,
            "vgf2p8affineinvqb",
        ),
        // AVX-512VNNI: 128-bit, 256-bit, and 512-bit EVEX
        (
            "vpdpbusd xmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x08, 0x50, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusd ymm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x28, 0x50, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusd zmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x48, 0x50, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpbusd",
        ),
        (
            "vpdpbusds zmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x48, 0x51, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpbusds",
        ),
        (
            "vpdpwssd zmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x48, 0x52, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpwssd",
        ),
        (
            "vpdpwssds zmm (EVEX)",
            &[0x62, 0xf2, 0x75, 0x48, 0x53, 0xc2],
            IsaFeature::Avx512Vnni,
            "vpdpwssds",
        ),
        // AVX-512VBMI: byte permutes (W=0) and vpmultishiftqb (W=1)
        (
            "vpermb xmm",
            &[0x62, 0xf2, 0x75, 0x08, 0x8d, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermb",
        ),
        (
            "vpermb zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x8d, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermb",
        ),
        (
            "vpermi2b xmm",
            &[0x62, 0xf2, 0x75, 0x08, 0x75, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermi2b",
        ),
        (
            "vpermi2b zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x75, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermi2b",
        ),
        (
            "vpermt2b xmm",
            &[0x62, 0xf2, 0x75, 0x08, 0x7d, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermt2b",
        ),
        (
            "vpermt2b zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x7d, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpermt2b",
        ),
        (
            "vpmultishiftqb xmm",
            &[0x62, 0xf2, 0xf5, 0x08, 0x83, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpmultishiftqb",
        ),
        (
            "vpmultishiftqb zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0x83, 0xc2],
            IsaFeature::Avx512Vbmi,
            "vpmultishiftqb",
        ),
        // Contrast: W=1 word permutes remain AVX-512BW (not VBMI)
        (
            "vpermw zmm (BW contrast)",
            &[0x62, 0xf2, 0xf5, 0x48, 0x8d, 0xc2],
            IsaFeature::Avx512Bw,
            "avx512bw",
        ),
        (
            "vpermi2w zmm (BW contrast)",
            &[0x62, 0xf2, 0xf5, 0x48, 0x75, 0xc2],
            IsaFeature::Avx512Bw,
            "avx512bw",
        ),
        (
            "vpermt2w zmm (BW contrast)",
            &[0x62, 0xf2, 0xf5, 0x48, 0x7d, 0xc2],
            IsaFeature::Avx512Bw,
            "avx512bw",
        ),
        // AVX-512BITALG
        (
            "vpopcntb xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0x54, 0xc1],
            IsaFeature::Avx512Bitalg,
            "vpopcntb",
        ),
        (
            "vpopcntb zmm",
            &[0x62, 0xf2, 0x7d, 0x48, 0x54, 0xc1],
            IsaFeature::Avx512Bitalg,
            "vpopcntb",
        ),
        (
            "vpopcntw xmm",
            &[0x62, 0xf2, 0xfd, 0x08, 0x54, 0xc1],
            IsaFeature::Avx512Bitalg,
            "vpopcntw",
        ),
        (
            "vpopcntw zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0x54, 0xc1],
            IsaFeature::Avx512Bitalg,
            "vpopcntw",
        ),
        (
            "vpshufbitqmb xmm",
            &[0x62, 0xf2, 0x75, 0x08, 0x8f, 0xca],
            IsaFeature::Avx512Bitalg,
            "vpshufbitqmb",
        ),
        (
            "vpshufbitqmb zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x8f, 0xca],
            IsaFeature::Avx512Bitalg,
            "vpshufbitqmb",
        ),
        // AVX-512VPOPCNTDQ
        (
            "vpopcntd xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0x55, 0xc1],
            IsaFeature::Avx512Vpopcntdq,
            "vpopcntd",
        ),
        (
            "vpopcntd zmm",
            &[0x62, 0xf2, 0x7d, 0x48, 0x55, 0xc1],
            IsaFeature::Avx512Vpopcntdq,
            "vpopcntd",
        ),
        (
            "vpopcntq xmm",
            &[0x62, 0xf2, 0xfd, 0x08, 0x55, 0xc1],
            IsaFeature::Avx512Vpopcntdq,
            "vpopcntq",
        ),
        (
            "vpopcntq zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0x55, 0xc1],
            IsaFeature::Avx512Vpopcntdq,
            "vpopcntq",
        ),
        // AVX-512IFMA
        (
            "vpmadd52luq xmm",
            &[0x62, 0xf2, 0xf5, 0x08, 0xb4, 0xc2],
            IsaFeature::Avx512Ifma,
            "vpmadd52luq",
        ),
        (
            "vpmadd52luq zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0xb4, 0xc2],
            IsaFeature::Avx512Ifma,
            "vpmadd52luq",
        ),
        (
            "vpmadd52huq xmm",
            &[0x62, 0xf2, 0xf5, 0x08, 0xb5, 0xc2],
            IsaFeature::Avx512Ifma,
            "vpmadd52huq",
        ),
        (
            "vpmadd52huq zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0xb5, 0xc2],
            IsaFeature::Avx512Ifma,
            "vpmadd52huq",
        ),
        // AVX-512BF16
        (
            "vdpbf16ps xmm",
            &[0x62, 0xf2, 0x76, 0x08, 0x52, 0xc2],
            IsaFeature::Avx512Bf16,
            "vdpbf16ps",
        ),
        (
            "vdpbf16ps zmm",
            &[0x62, 0xf2, 0x76, 0x48, 0x52, 0xc2],
            IsaFeature::Avx512Bf16,
            "vdpbf16ps",
        ),
        (
            "vcvtneps2bf16 xmm",
            &[0x62, 0xf2, 0x7e, 0x08, 0x72, 0xc1],
            IsaFeature::Avx512Bf16,
            "vcvtneps2bf16",
        ),
        (
            "vcvtneps2bf16 ymm",
            &[0x62, 0xf2, 0x7e, 0x28, 0x72, 0xc1],
            IsaFeature::Avx512Bf16,
            "vcvtneps2bf16",
        ),
        (
            "vcvtneps2bf16 zmm",
            &[0x62, 0xf2, 0x7e, 0x48, 0x72, 0xc1],
            IsaFeature::Avx512Bf16,
            "vcvtneps2bf16",
        ),
        (
            "vcvtne2ps2bf16 xmm",
            &[0x62, 0xf2, 0x77, 0x08, 0x72, 0xc2],
            IsaFeature::Avx512Bf16,
            "vcvtne2ps2bf16",
        ),
        (
            "vcvtne2ps2bf16 zmm",
            &[0x62, 0xf2, 0x77, 0x48, 0x72, 0xc2],
            IsaFeature::Avx512Bf16,
            "vcvtne2ps2bf16",
        ),
        // AVX-512FP16: EVEX map 5, map 6, and map 3 FP16 encodings
        (
            "vaddph xmm (map5)",
            &[0x62, 0xf5, 0x74, 0x08, 0x58, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vaddph zmm (map5)",
            &[0x62, 0xf5, 0x74, 0x48, 0x58, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vaddsh xmm (map5)",
            &[0x62, 0xf5, 0x76, 0x08, 0x58, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vmovsh mem (map5)",
            &[0x62, 0xf5, 0x7e, 0x08, 0x11, 0x0f],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vmovw gpr (map5)",
            &[0x62, 0xf5, 0x7d, 0x08, 0x6e, 0xc0],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vcvtps2phx zmm (map5)",
            &[0x62, 0xf5, 0x7d, 0x48, 0x1d, 0xc1],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfmadd213ph zmm (map6)",
            &[0x62, 0xf6, 0x75, 0x48, 0xa8, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfmadd213sh xmm (map6)",
            &[0x62, 0xf6, 0x75, 0x08, 0xa9, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfmulcph zmm (map6)",
            &[0x62, 0xf6, 0x76, 0x48, 0xd6, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfcmulcph zmm (map6)",
            &[0x62, 0xf6, 0x77, 0x48, 0xd6, 0xc2],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vcvtph2psx zmm (map6)",
            &[0x62, 0xf6, 0x7d, 0x48, 0x13, 0xc1],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfpclassph zmm (map3)",
            &[0x62, 0xf3, 0x7c, 0x48, 0x66, 0xc9, 0x01],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfpclasssh xmm (map3)",
            &[0x62, 0xf3, 0x7c, 0x08, 0x67, 0xc9, 0x01],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vgetmantph zmm (map3)",
            &[0x62, 0xf3, 0x7c, 0x48, 0x26, 0xc1, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vrndscaleph zmm (map3)",
            &[0x62, 0xf3, 0x7c, 0x48, 0x08, 0xc1, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vreduceph zmm (map3)",
            &[0x62, 0xf3, 0x7c, 0x48, 0x56, 0xc1, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
    ];

    for (name, raw, expected_feature, expected_mnemonic) in cases {
        let mut buf = raw.to_vec();
        buf.push(0xc3);
        let d = decode_one(&buf);
        assert!(!d.invalid, "{name} decoded as invalid");
        assert_eq!(d.len as usize, raw.len(), "{name} wrong length");
        assert_eq!(d.feature, *expected_feature, "{name} wrong feature");
        assert_eq!(d.mnemonic, *expected_mnemonic, "{name} wrong mnemonic");
        let next = decode_one(&buf[d.len as usize..]);
        assert!(
            !next.invalid && next.len == 1,
            "{name} misaligned next insn"
        );
    }
}

#[test]
fn decodes_scalar_fp16_cd_vbmi2_modern_vex_cmpxchg16b_and_fsgsbase() {
    let cases: &[(&str, &[u8], IsaFeature, &str)] = &[
        // Scalar AVX-512FP16 Map 3 ops (NP pp=0 as emitted by GNU as/g++ AND F3 pp=2)
        (
            "vrndscalesh xmm (pp=0)",
            &[0x62, 0xf3, 0x74, 0x08, 0x0a, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vgetmantsh xmm (pp=0)",
            &[0x62, 0xf3, 0x74, 0x08, 0x27, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vreducesh xmm (pp=0)",
            &[0x62, 0xf3, 0x74, 0x08, 0x57, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfpclasssh xmm (pp=0)",
            &[0x62, 0xf3, 0x7c, 0x08, 0x67, 0xc9, 0x01],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vrndscalesh xmm (pp=2)",
            &[0x62, 0xf3, 0x76, 0x08, 0x0a, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vgetmantsh xmm (pp=2)",
            &[0x62, 0xf3, 0x76, 0x08, 0x27, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vreducesh xmm (pp=2)",
            &[0x62, 0xf3, 0x76, 0x08, 0x57, 0xc2, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vfpclasssh xmm (pp=2)",
            &[0x62, 0xf3, 0x7e, 0x08, 0x67, 0xc9, 0x01],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        (
            "vcmpsh xmm (pp=2)",
            &[0x62, 0xf3, 0x76, 0x08, 0xc2, 0xca, 0x00],
            IsaFeature::Avx512Fp16,
            "avx512fp16",
        ),
        // AVX-512CD (128-bit and 512-bit)
        (
            "vplzcntd xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0x44, 0xc1],
            IsaFeature::Avx512Cd,
            "vplzcntd",
        ),
        (
            "vplzcntd zmm",
            &[0x62, 0xf2, 0x7d, 0x48, 0x44, 0xc1],
            IsaFeature::Avx512Cd,
            "vplzcntd",
        ),
        (
            "vplzcntq zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0x44, 0xc1],
            IsaFeature::Avx512Cd,
            "vplzcntq",
        ),
        (
            "vpconflictd xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0xc4, 0xc1],
            IsaFeature::Avx512Cd,
            "vpconflictd",
        ),
        (
            "vpconflictq zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0xc4, 0xc1],
            IsaFeature::Avx512Cd,
            "vpconflictq",
        ),
        // AVX-512VBMI2 (EVEX map 2 and map 3, 128-bit and 512-bit)
        (
            "vpexpandb xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0x62, 0xc1],
            IsaFeature::Avx512Vbmi2,
            "vpexpandb",
        ),
        (
            "vpexpandw zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0x62, 0xc1],
            IsaFeature::Avx512Vbmi2,
            "vpexpandw",
        ),
        (
            "vpcompressb xmm",
            &[0x62, 0xf2, 0x7d, 0x08, 0x63, 0xc1],
            IsaFeature::Avx512Vbmi2,
            "vpcompressb",
        ),
        (
            "vpcompressw zmm",
            &[0x62, 0xf2, 0xfd, 0x48, 0x63, 0xc1],
            IsaFeature::Avx512Vbmi2,
            "vpcompressw",
        ),
        (
            "vpshldvw xmm",
            &[0x62, 0xf2, 0xf5, 0x08, 0x70, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshldvw",
        ),
        (
            "vpshldvd zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x71, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshldvd",
        ),
        (
            "vpshldvq zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0x71, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshldvq",
        ),
        (
            "vpshrdvw zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0x72, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshrdvw",
        ),
        (
            "vpshrdvd zmm",
            &[0x62, 0xf2, 0x75, 0x48, 0x73, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshrdvd",
        ),
        (
            "vpshrdvq zmm",
            &[0x62, 0xf2, 0xf5, 0x48, 0x73, 0xc2],
            IsaFeature::Avx512Vbmi2,
            "vpshrdvq",
        ),
        (
            "vpshldw xmm (map3)",
            &[0x62, 0xf3, 0xf5, 0x08, 0x70, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshldw",
        ),
        (
            "vpshldd zmm (map3)",
            &[0x62, 0xf3, 0x75, 0x48, 0x71, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshldd",
        ),
        (
            "vpshldq zmm (map3)",
            &[0x62, 0xf3, 0xf5, 0x48, 0x71, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshldq",
        ),
        (
            "vpshrdw zmm (map3)",
            &[0x62, 0xf3, 0xf5, 0x48, 0x72, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshrdw",
        ),
        (
            "vpshrdd zmm (map3)",
            &[0x62, 0xf3, 0x75, 0x48, 0x73, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshrdd",
        ),
        (
            "vpshrdq zmm (map3)",
            &[0x62, 0xf3, 0xf5, 0x48, 0x73, 0xc2, 0x01],
            IsaFeature::Avx512Vbmi2,
            "vpshrdq",
        ),
        // AVX-IFMA (VEX map 2)
        (
            "vpmadd52luq xmm (VEX)",
            &[0xc4, 0xe2, 0xf1, 0xb4, 0xc2],
            IsaFeature::AvxIfma,
            "vpmadd52luq",
        ),
        (
            "vpmadd52luq ymm (VEX)",
            &[0xc4, 0xe2, 0xf5, 0xb4, 0xc2],
            IsaFeature::AvxIfma,
            "vpmadd52luq",
        ),
        (
            "vpmadd52huq xmm (VEX)",
            &[0xc4, 0xe2, 0xf1, 0xb5, 0xc2],
            IsaFeature::AvxIfma,
            "vpmadd52huq",
        ),
        (
            "vpmadd52huq ymm (VEX)",
            &[0xc4, 0xe2, 0xf5, 0xb5, 0xc2],
            IsaFeature::AvxIfma,
            "vpmadd52huq",
        ),
        // AVX-VNNI-INT8 (VEX map 2)
        (
            "vpdpbssd xmm",
            &[0xc4, 0xe2, 0x73, 0x50, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbssd",
        ),
        (
            "vpdpbssds ymm",
            &[0xc4, 0xe2, 0x77, 0x51, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbssds",
        ),
        (
            "vpdpbsud ymm",
            &[0xc4, 0xe2, 0x76, 0x50, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbsud",
        ),
        (
            "vpdpbsuds ymm",
            &[0xc4, 0xe2, 0x76, 0x51, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbsuds",
        ),
        (
            "vpdpbuud ymm",
            &[0xc4, 0xe2, 0x74, 0x50, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbuud",
        ),
        (
            "vpdpbuuds ymm",
            &[0xc4, 0xe2, 0x74, 0x51, 0xc2],
            IsaFeature::AvxVnniInt8,
            "vpdpbuuds",
        ),
        // AVX-NE-CONVERT (VEX map 2)
        (
            "vbcstnebf162ps ymm",
            &[0xc4, 0xe2, 0x7e, 0xb1, 0x07],
            IsaFeature::AvxNeConvert,
            "vbcstnebf162ps",
        ),
        (
            "vbcstnesh2ps ymm",
            &[0xc4, 0xe2, 0x7d, 0xb1, 0x07],
            IsaFeature::AvxNeConvert,
            "vbcstnesh2ps",
        ),
        (
            "vcvtneebf162ps ymm",
            &[0xc4, 0xe2, 0x7e, 0xb0, 0x07],
            IsaFeature::AvxNeConvert,
            "vcvtneebf162ps",
        ),
        (
            "vcvtneeph2ps ymm",
            &[0xc4, 0xe2, 0x7d, 0xb0, 0x07],
            IsaFeature::AvxNeConvert,
            "vcvtneeph2ps",
        ),
        (
            "vcvtneobf162ps ymm",
            &[0xc4, 0xe2, 0x7f, 0xb0, 0x07],
            IsaFeature::AvxNeConvert,
            "vcvtneobf162ps",
        ),
        (
            "vcvtneoph2ps ymm",
            &[0xc4, 0xe2, 0x7c, 0xb0, 0x07],
            IsaFeature::AvxNeConvert,
            "vcvtneoph2ps",
        ),
        (
            "vcvtneps2bf16 xmm (VEX)",
            &[0xc4, 0xe2, 0x7a, 0x72, 0xc1],
            IsaFeature::AvxNeConvert,
            "vcvtneps2bf16",
        ),
        (
            "vcvtneps2bf16 ymm (VEX)",
            &[0xc4, 0xe2, 0x7e, 0x72, 0xc1],
            IsaFeature::AvxNeConvert,
            "vcvtneps2bf16",
        ),
        // SHA512 (VEX.256.F2.0F38.W0 CB/CC/CD)
        (
            "vsha512rnds2 ymm",
            &[0xc4, 0xe2, 0x77, 0xcb, 0xc2],
            IsaFeature::Sha512,
            "vsha512rnds2",
        ),
        (
            "vsha512msg1 ymm",
            &[0xc4, 0xe2, 0x7f, 0xcc, 0xc1],
            IsaFeature::Sha512,
            "vsha512msg1",
        ),
        (
            "vsha512msg2 ymm",
            &[0xc4, 0xe2, 0x7f, 0xcd, 0xc1],
            IsaFeature::Sha512,
            "vsha512msg2",
        ),
        // CMPXCHG16B (with and without LOCK prefix) vs CMPXCHG8B
        (
            "lock cmpxchg16b [rdi]",
            &[0xf0, 0x48, 0x0f, 0xc7, 0x0f],
            IsaFeature::Cmpxchg16b,
            "cmpxchg16b",
        ),
        (
            "cmpxchg16b [rdi]",
            &[0x48, 0x0f, 0xc7, 0x0f],
            IsaFeature::Cmpxchg16b,
            "cmpxchg16b",
        ),
        (
            "cmpxchg8b [rdi] contrast",
            &[0x0f, 0xc7, 0x0f],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        // FSGSBASE (F3 0F AE /0..=3, mod=3) vs non-FSGSBASE 0F AE encodings
        (
            "rdfsbase eax",
            &[0xf3, 0x0f, 0xae, 0xc0],
            IsaFeature::Fsgsbase,
            "rdfsbase",
        ),
        (
            "rdfsbase rax",
            &[0xf3, 0x48, 0x0f, 0xae, 0xc0],
            IsaFeature::Fsgsbase,
            "rdfsbase",
        ),
        (
            "rdgsbase rax",
            &[0xf3, 0x48, 0x0f, 0xae, 0xc8],
            IsaFeature::Fsgsbase,
            "rdgsbase",
        ),
        (
            "wrfsbase rax",
            &[0xf3, 0x48, 0x0f, 0xae, 0xd0],
            IsaFeature::Fsgsbase,
            "wrfsbase",
        ),
        (
            "wrgsbase rax",
            &[0xf3, 0x48, 0x0f, 0xae, 0xd8],
            IsaFeature::Fsgsbase,
            "wrgsbase",
        ),
        (
            "clflush [rdi] contrast",
            &[0x0f, 0xae, 0x3f],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "lfence contrast",
            &[0x0f, 0xae, 0xe8],
            IsaFeature::Baseline,
            "x86-0f",
        ),
        (
            "incsspd eax contrast (F3 0F AE /5)",
            &[0xf3, 0x0f, 0xae, 0xe8],
            IsaFeature::Baseline,
            "x86-0f",
        ),
    ];

    for (name, raw, expected_feature, expected_mnemonic) in cases {
        let mut buf = raw.to_vec();
        buf.push(0xc3);
        let d = decode_one(&buf);
        assert!(!d.invalid, "{name} decoded as invalid");
        assert_eq!(d.len as usize, raw.len(), "{name} wrong length");
        assert_eq!(d.feature, *expected_feature, "{name} wrong feature");
        assert_eq!(d.mnemonic, *expected_mnemonic, "{name} wrong mnemonic");
        let next = decode_one(&buf[d.len as usize..]);
        assert!(
            !next.invalid && next.len == 1,
            "{name} misaligned next insn"
        );
    }
}
