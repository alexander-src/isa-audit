use isa_audit::decoder_aarch64::decode_one_aarch64;
use isa_audit::isa::IsaFeature;

#[test]
fn decodes_all_17_aarch64_feature_classes_and_baseline_contrasts() {
    // Every 4-byte encoding below was verified against LLVM 23.1.4 `llvm-mc -triple=aarch64-linux-gnu`.
    let cases: &[(&str, [u8; 4], IsaFeature)] = &[
        // --- 1. Armv8Base (baseline ARMv8.0-A + NEON/FP + baseline FP16 converts + 8-bit PMULL) ---
        ("nop", [0x1f, 0x20, 0x03, 0xd5], IsaFeature::Armv8Base),
        ("ret", [0xc0, 0x03, 0x5f, 0xd6], IsaFeature::Armv8Base),
        (
            "add x0,x1,x2",
            [0x20, 0x00, 0x02, 0x8b],
            IsaFeature::Armv8Base,
        ),
        (
            "sub w0,w1,w2",
            [0x20, 0x00, 0x02, 0x4b],
            IsaFeature::Armv8Base,
        ),
        (
            "ldr x0,[x1,#8]",
            [0x20, 0x04, 0x40, 0xf9],
            IsaFeature::Armv8Base,
        ),
        (
            "str x0,[sp,#-16]!",
            [0xe0, 0x0f, 0x1f, 0xf8],
            IsaFeature::Armv8Base,
        ),
        ("b #0", [0x00, 0x00, 0x00, 0x14], IsaFeature::Armv8Base),
        ("bl #0", [0x00, 0x00, 0x00, 0x94], IsaFeature::Armv8Base),
        (
            "fadd s0,s1,s2",
            [0x20, 0x28, 0x22, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fadd d0,d1,d2",
            [0x20, 0x28, 0x62, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fadd v0.4s",
            [0x20, 0xd4, 0x22, 0x4e],
            IsaFeature::Armv8Base,
        ),
        (
            "fadd v0.2d",
            [0x20, 0xd4, 0x62, 0x4e],
            IsaFeature::Armv8Base,
        ),
        (
            "add v0.16b",
            [0x20, 0x84, 0x22, 0x4e],
            IsaFeature::Armv8Base,
        ),
        ("sub v0.4s", [0x20, 0x84, 0xa2, 0x6e], IsaFeature::Armv8Base),
        ("sub v0.8h", [0x20, 0x84, 0x62, 0x6e], IsaFeature::Armv8Base),
        ("mla v0.4s", [0x20, 0x94, 0xa2, 0x4e], IsaFeature::Armv8Base),
        ("mls v0.4s", [0x20, 0x94, 0xa2, 0x6e], IsaFeature::Armv8Base),
        ("mul v0.4s", [0x20, 0x9c, 0xa2, 0x4e], IsaFeature::Armv8Base),
        (
            "sqdmulh v0.4s",
            [0x20, 0xb4, 0xa2, 0x4e],
            IsaFeature::Armv8Base,
        ),
        (
            "sqrdmulh v0.4s",
            [0x20, 0xb4, 0xa2, 0x6e],
            IsaFeature::Armv8Base,
        ),
        (
            "sqrdmulh s0",
            [0x20, 0xb4, 0xa2, 0x7e],
            IsaFeature::Armv8Base,
        ),
        (
            "sqrdmulh v0.4s idx",
            [0x20, 0xd0, 0x82, 0x4f],
            IsaFeature::Armv8Base,
        ),
        (
            "fmla v0.4s",
            [0x20, 0xcc, 0x22, 0x4e],
            IsaFeature::Armv8Base,
        ),
        (
            "fmla v0.4s idx",
            [0x20, 0x10, 0x82, 0x4f],
            IsaFeature::Armv8Base,
        ),
        (
            "fsqrt v0.4s",
            [0x20, 0xf8, 0xa1, 0x6e],
            IsaFeature::Armv8Base,
        ),
        (
            "ldaxr x0,[x1]",
            [0x20, 0xfc, 0x5f, 0xc8],
            IsaFeature::Armv8Base,
        ),
        (
            "stlxr w2,x0,[x1]",
            [0x20, 0xfc, 0x02, 0xc8],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvt h0,s0",
            [0x00, 0xc0, 0x23, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvt h0,d0",
            [0x00, 0xc0, 0x63, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvt s0,h0",
            [0x00, 0x40, 0xe2, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvt d0,h0",
            [0x00, 0xc0, 0xe2, 0x1e],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvtn v0.4h,v1.4s",
            [0x20, 0x68, 0x21, 0x0e],
            IsaFeature::Armv8Base,
        ),
        (
            "fcvtl v0.4s,v1.4h",
            [0x20, 0x78, 0x21, 0x0e],
            IsaFeature::Armv8Base,
        ),
        (
            "pmull v0.8h (8-bit)",
            [0x20, 0xe0, 0x22, 0x0e],
            IsaFeature::Armv8Base,
        ),
        (
            "pmull2 v0.8h (8-bit)",
            [0x20, 0xe0, 0x22, 0x4e],
            IsaFeature::Armv8Base,
        ),
        // --- 2. ArmCrc32 ---
        ("crc32b", [0x20, 0x40, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32h", [0x20, 0x44, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32w", [0x20, 0x48, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32x", [0x20, 0x4c, 0xc2, 0x9a], IsaFeature::ArmCrc32),
        ("crc32cb", [0x20, 0x50, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32ch", [0x20, 0x54, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32cw", [0x20, 0x58, 0xc2, 0x1a], IsaFeature::ArmCrc32),
        ("crc32cx", [0x20, 0x5c, 0xc2, 0x9a], IsaFeature::ArmCrc32),
        // --- 3. ArmLse ---
        ("cas w", [0x41, 0x7c, 0xa0, 0x88], IsaFeature::ArmLse),
        ("casa x", [0x41, 0x7c, 0xe0, 0xc8], IsaFeature::ArmLse),
        ("casl x", [0x41, 0xfc, 0xa0, 0xc8], IsaFeature::ArmLse),
        ("casal x", [0x41, 0xfc, 0xe0, 0xc8], IsaFeature::ArmLse),
        ("casb", [0x41, 0x7c, 0xa0, 0x08], IsaFeature::ArmLse),
        ("cash", [0x41, 0x7c, 0xa0, 0x48], IsaFeature::ArmLse),
        ("casp w", [0x82, 0x7c, 0x20, 0x08], IsaFeature::ArmLse),
        ("caspal x", [0x82, 0xfc, 0x60, 0x48], IsaFeature::ArmLse),
        ("ldadd w", [0x41, 0x00, 0x20, 0xb8], IsaFeature::ArmLse),
        ("ldaddal x", [0x41, 0x00, 0xe0, 0xf8], IsaFeature::ArmLse),
        ("ldaddb", [0x41, 0x00, 0x20, 0x38], IsaFeature::ArmLse),
        ("ldaddh", [0x41, 0x00, 0x20, 0x78], IsaFeature::ArmLse),
        ("ldclr x", [0x41, 0x10, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldeor x", [0x41, 0x20, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldset x", [0x41, 0x30, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldsmax x", [0x41, 0x40, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldsmin x", [0x41, 0x50, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldumax x", [0x41, 0x60, 0x20, 0xf8], IsaFeature::ArmLse),
        ("ldumin x", [0x41, 0x70, 0x20, 0xf8], IsaFeature::ArmLse),
        ("swp w", [0x41, 0x80, 0x20, 0xb8], IsaFeature::ArmLse),
        ("swpal x", [0x41, 0x80, 0xe0, 0xf8], IsaFeature::ArmLse),
        ("swpb", [0x41, 0x80, 0x20, 0x38], IsaFeature::ArmLse),
        ("swph", [0x41, 0x80, 0x20, 0x78], IsaFeature::ArmLse),
        // --- 4. ArmRdm ---
        (
            "sqrdmlah v0.4s",
            [0x20, 0x84, 0x82, 0x6e],
            IsaFeature::ArmRdm,
        ),
        (
            "sqrdmlah v0.8h",
            [0x20, 0x84, 0x42, 0x6e],
            IsaFeature::ArmRdm,
        ),
        (
            "sqrdmlsh v0.4s",
            [0x20, 0x8c, 0x82, 0x6e],
            IsaFeature::ArmRdm,
        ),
        ("sqrdmlah s0", [0x20, 0x84, 0x82, 0x7e], IsaFeature::ArmRdm),
        ("sqrdmlah h0", [0x20, 0x84, 0x42, 0x7e], IsaFeature::ArmRdm),
        ("sqrdmlsh s0", [0x20, 0x8c, 0x82, 0x7e], IsaFeature::ArmRdm),
        (
            "sqrdmlah v0.4s idx",
            [0x20, 0xd0, 0x82, 0x6f],
            IsaFeature::ArmRdm,
        ),
        (
            "sqrdmlsh v0.8h idx",
            [0x20, 0xf0, 0x52, 0x6f],
            IsaFeature::ArmRdm,
        ),
        (
            "sqrdmlah s0 idx",
            [0x20, 0xd0, 0x82, 0x7f],
            IsaFeature::ArmRdm,
        ),
        (
            "sqrdmlsh h0 idx",
            [0x20, 0xf0, 0x42, 0x7f],
            IsaFeature::ArmRdm,
        ),
        // --- 5. ArmAes ---
        ("aese", [0x20, 0x48, 0x28, 0x4e], IsaFeature::ArmAes),
        ("aesd", [0x20, 0x58, 0x28, 0x4e], IsaFeature::ArmAes),
        ("aesmc", [0x20, 0x68, 0x28, 0x4e], IsaFeature::ArmAes),
        ("aesimc", [0x20, 0x78, 0x28, 0x4e], IsaFeature::ArmAes),
        // --- 6. ArmPmull ---
        (
            "pmull v0.1q",
            [0x20, 0xe0, 0xe2, 0x0e],
            IsaFeature::ArmPmull,
        ),
        (
            "pmull2 v0.1q",
            [0x20, 0xe0, 0xe2, 0x4e],
            IsaFeature::ArmPmull,
        ),
        // --- 7. ArmSha2 ---
        ("sha1c", [0x20, 0x00, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha1p", [0x20, 0x10, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha1m", [0x20, 0x20, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha1su0", [0x20, 0x30, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha1h", [0x20, 0x08, 0x28, 0x5e], IsaFeature::ArmSha2),
        ("sha1su1", [0x20, 0x18, 0x28, 0x5e], IsaFeature::ArmSha2),
        ("sha256h", [0x20, 0x40, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha256h2", [0x20, 0x50, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha256su0", [0x20, 0x28, 0x28, 0x5e], IsaFeature::ArmSha2),
        ("sha256su1", [0x20, 0x60, 0x02, 0x5e], IsaFeature::ArmSha2),
        ("sha512h", [0x20, 0x80, 0x62, 0xce], IsaFeature::ArmSha2),
        ("sha512h2", [0x20, 0x84, 0x62, 0xce], IsaFeature::ArmSha2),
        ("sha512su0", [0x20, 0x80, 0xc0, 0xce], IsaFeature::ArmSha2),
        ("sha512su1", [0x20, 0x88, 0x62, 0xce], IsaFeature::ArmSha2),
        // --- 8. ArmSha3 ---
        ("eor3", [0x20, 0x0c, 0x02, 0xce], IsaFeature::ArmSha3),
        ("bcax", [0x20, 0x0c, 0x22, 0xce], IsaFeature::ArmSha3),
        ("rax1", [0x20, 0x8c, 0x62, 0xce], IsaFeature::ArmSha3),
        ("xar", [0x20, 0x0c, 0x82, 0xce], IsaFeature::ArmSha3),
        // --- 9. ArmFp16 ---
        (
            "fadd h0,h1,h2",
            [0x20, 0x28, 0xe2, 0x1e],
            IsaFeature::ArmFp16,
        ),
        (
            "fsub h0,h1,h2",
            [0x20, 0x38, 0xe2, 0x1e],
            IsaFeature::ArmFp16,
        ),
        (
            "fmul h0,h1,h2",
            [0x20, 0x08, 0xe2, 0x1e],
            IsaFeature::ArmFp16,
        ),
        (
            "fdiv h0,h1,h2",
            [0x20, 0x18, 0xe2, 0x1e],
            IsaFeature::ArmFp16,
        ),
        (
            "fmadd h0,h1,h2,h3",
            [0x20, 0x0c, 0xc2, 0x1f],
            IsaFeature::ArmFp16,
        ),
        ("fsqrt h0,h1", [0x20, 0xc0, 0xe1, 0x1e], IsaFeature::ArmFp16),
        ("fcmp h0,h1", [0x00, 0x20, 0xe1, 0x1e], IsaFeature::ArmFp16),
        ("fmov h0,w0", [0x00, 0x00, 0xe7, 0x1e], IsaFeature::ArmFp16),
        ("fmov w0,h0", [0x00, 0x00, 0xe6, 0x1e], IsaFeature::ArmFp16),
        (
            "fcvtzs w0,h0",
            [0x00, 0x00, 0xf8, 0x1e],
            IsaFeature::ArmFp16,
        ),
        ("scvtf h0,w0", [0x00, 0x00, 0xe2, 0x1e], IsaFeature::ArmFp16),
        ("fadd v0.8h", [0x20, 0x14, 0x42, 0x4e], IsaFeature::ArmFp16),
        ("fadd v0.4h", [0x20, 0x14, 0x42, 0x0e], IsaFeature::ArmFp16),
        ("fmul v0.8h", [0x20, 0x1c, 0x42, 0x6e], IsaFeature::ArmFp16),
        ("fmla v0.8h", [0x20, 0x0c, 0x42, 0x4e], IsaFeature::ArmFp16),
        (
            "fmla v0.8h idx",
            [0x20, 0x10, 0x02, 0x4f],
            IsaFeature::ArmFp16,
        ),
        ("fmax v0.8h", [0x20, 0x34, 0x42, 0x4e], IsaFeature::ArmFp16),
        (
            "fmaxnm v0.8h",
            [0x20, 0x04, 0x42, 0x4e],
            IsaFeature::ArmFp16,
        ),
        ("fsqrt v0.8h", [0x20, 0xf8, 0xf9, 0x6e], IsaFeature::ArmFp16),
        // --- 10. ArmDotprod ---
        (
            "sdot v0.4s",
            [0x20, 0x94, 0x82, 0x4e],
            IsaFeature::ArmDotprod,
        ),
        (
            "udot v0.4s",
            [0x20, 0x94, 0x82, 0x6e],
            IsaFeature::ArmDotprod,
        ),
        (
            "sdot v0.2s",
            [0x20, 0x94, 0x82, 0x0e],
            IsaFeature::ArmDotprod,
        ),
        (
            "udot v0.2s",
            [0x20, 0x94, 0x82, 0x2e],
            IsaFeature::ArmDotprod,
        ),
        ("sdot idx", [0x20, 0xe0, 0x82, 0x4f], IsaFeature::ArmDotprod),
        ("udot idx", [0x20, 0xe0, 0xa2, 0x6f], IsaFeature::ArmDotprod),
        // --- 11. ArmRcpc ---
        ("ldaprb", [0x20, 0xc0, 0xbf, 0x38], IsaFeature::ArmRcpc),
        ("ldaprh", [0x20, 0xc0, 0xbf, 0x78], IsaFeature::ArmRcpc),
        ("ldapr w", [0x20, 0xc0, 0xbf, 0xb8], IsaFeature::ArmRcpc),
        ("ldapr x", [0x20, 0xc0, 0xbf, 0xf8], IsaFeature::ArmRcpc),
        // --- 12. ArmPauth ---
        ("pacia", [0x20, 0x00, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("pacib", [0x20, 0x04, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("pacda", [0x20, 0x08, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("pacdb", [0x20, 0x0c, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("autia", [0x20, 0x10, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("autib", [0x20, 0x14, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("autda", [0x20, 0x18, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("autdb", [0x20, 0x1c, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("paciaz", [0x1f, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("pacibz", [0x5f, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("paciasp", [0x3f, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("pacibsp", [0x7f, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("autiaz", [0x9f, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("autibz", [0xdf, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("autiasp", [0xbf, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("autibsp", [0xff, 0x23, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("xpaci x0", [0xe0, 0x43, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("xpacd x0", [0xe0, 0x47, 0xc1, 0xda], IsaFeature::ArmPauth),
        ("xpaclri", [0xff, 0x20, 0x03, 0xd5], IsaFeature::ArmPauth),
        ("pacga", [0x20, 0x30, 0xc2, 0x9a], IsaFeature::ArmPauth),
        ("retaa", [0xff, 0x0b, 0x5f, 0xd6], IsaFeature::ArmPauth),
        ("retab", [0xff, 0x0f, 0x5f, 0xd6], IsaFeature::ArmPauth),
        ("braa", [0x01, 0x08, 0x1f, 0xd7], IsaFeature::ArmPauth),
        ("blraa", [0x01, 0x08, 0x3f, 0xd7], IsaFeature::ArmPauth),
        ("braaz", [0x1f, 0x08, 0x1f, 0xd6], IsaFeature::ArmPauth),
        ("blraaz", [0x1f, 0x08, 0x3f, 0xd6], IsaFeature::ArmPauth),
        ("ldraa", [0x20, 0x14, 0x20, 0xf8], IsaFeature::ArmPauth),
        ("ldrab", [0x20, 0x1c, 0xa0, 0xf8], IsaFeature::ArmPauth),
        // --- 13. ArmBti ---
        ("bti", [0x1f, 0x24, 0x03, 0xd5], IsaFeature::ArmBti),
        ("bti c", [0x5f, 0x24, 0x03, 0xd5], IsaFeature::ArmBti),
        ("bti j", [0x9f, 0x24, 0x03, 0xd5], IsaFeature::ArmBti),
        ("bti jc", [0xdf, 0x24, 0x03, 0xd5], IsaFeature::ArmBti),
        // --- 14. ArmBf16 ---
        ("bfdot v0.4s", [0x20, 0xfc, 0x42, 0x6e], IsaFeature::ArmBf16),
        ("bfdot v0.2s", [0x20, 0xfc, 0x42, 0x2e], IsaFeature::ArmBf16),
        ("bfdot idx", [0x20, 0xf0, 0x42, 0x4f], IsaFeature::ArmBf16),
        ("bfmmla", [0x20, 0xec, 0x42, 0x6e], IsaFeature::ArmBf16),
        ("bfmlalb", [0x20, 0xfc, 0xc2, 0x2e], IsaFeature::ArmBf16),
        ("bfmlalt", [0x20, 0xfc, 0xc2, 0x6e], IsaFeature::ArmBf16),
        ("bfmlalb idx", [0x20, 0xf0, 0xc2, 0x0f], IsaFeature::ArmBf16),
        ("bfcvt", [0x20, 0x40, 0x63, 0x1e], IsaFeature::ArmBf16),
        ("bfcvtn", [0x20, 0x68, 0xa1, 0x0e], IsaFeature::ArmBf16),
        ("bfcvtn2", [0x20, 0x68, 0xa1, 0x4e], IsaFeature::ArmBf16),
        // --- 15. ArmI8mm ---
        ("smmla", [0x20, 0xa4, 0x82, 0x4e], IsaFeature::ArmI8mm),
        ("ummla", [0x20, 0xa4, 0x82, 0x6e], IsaFeature::ArmI8mm),
        ("usmmla", [0x20, 0xac, 0x82, 0x4e], IsaFeature::ArmI8mm),
        ("usdot", [0x20, 0x9c, 0x82, 0x4e], IsaFeature::ArmI8mm),
        ("usdot idx", [0x20, 0xf0, 0x82, 0x4f], IsaFeature::ArmI8mm),
        ("sudot idx", [0x20, 0xf0, 0x02, 0x4f], IsaFeature::ArmI8mm),
        // --- 16. ArmSve ---
        ("sve add", [0x20, 0x00, 0xa2, 0x04], IsaFeature::ArmSve),
        ("sve add pred", [0x20, 0x00, 0xc0, 0x04], IsaFeature::ArmSve),
        ("sve fadd", [0x20, 0x00, 0x82, 0x65], IsaFeature::ArmSve),
        ("sve fmla", [0x20, 0x00, 0xa2, 0x65], IsaFeature::ArmSve),
        ("sve whilelt", [0x00, 0x14, 0xa1, 0x25], IsaFeature::ArmSve),
        ("sve ptrue", [0xe0, 0xe3, 0x98, 0x25], IsaFeature::ArmSve),
        ("sve cntw", [0xe0, 0xe3, 0xa0, 0x04], IsaFeature::ArmSve),
        ("sve ld1w", [0x20, 0xa0, 0x40, 0xa5], IsaFeature::ArmSve),
        ("sve st1w", [0x20, 0xe0, 0x40, 0xe5], IsaFeature::ArmSve),
        ("sve rdvl", [0x20, 0x50, 0xbf, 0x04], IsaFeature::ArmSve),
        ("sve index", [0x00, 0x40, 0xa1, 0x04], IsaFeature::ArmSve),
        ("sve mul pred", [0x20, 0x00, 0x90, 0x04], IsaFeature::ArmSve),
        ("sve sel", [0x20, 0xc0, 0xa2, 0x05], IsaFeature::ArmSve),
        ("sve1 sdot", [0x20, 0x00, 0x82, 0x44], IsaFeature::ArmSve),
        // --- 17. ArmSve2 ---
        ("sve2 addp", [0x20, 0xa0, 0x91, 0x44], IsaFeature::ArmSve2),
        ("sve2 saba", [0x20, 0xf8, 0x82, 0x45], IsaFeature::ArmSve2),
        ("sve2 uaba", [0x20, 0xfc, 0x82, 0x45], IsaFeature::ArmSve2),
        ("sve2 sqadd", [0x20, 0x80, 0x98, 0x44], IsaFeature::ArmSve2),
        ("sve2 eor3", [0x40, 0x38, 0x21, 0x04], IsaFeature::ArmSve2),
        ("sve2 xar #1", [0x20, 0x34, 0xff, 0x04], IsaFeature::ArmSve2),
        (
            "sve2 xar #32",
            [0x20, 0x34, 0xe0, 0x04],
            IsaFeature::ArmSve2,
        ),
        ("sve2 xar .h", [0x20, 0x34, 0x3f, 0x04], IsaFeature::ArmSve2),
        ("sve2 bcax", [0x40, 0x38, 0x61, 0x04], IsaFeature::ArmSve2),
        ("sve2 bsl", [0x40, 0x3c, 0x21, 0x04], IsaFeature::ArmSve2),
        ("sve2 bsl1n", [0x40, 0x3c, 0x61, 0x04], IsaFeature::ArmSve2),
        ("sve2 nbsl", [0x40, 0x3c, 0xe1, 0x04], IsaFeature::ArmSve2),
        ("sve2 sadalp", [0x20, 0xa0, 0xc4, 0x44], IsaFeature::ArmSve2),
        (
            "sve2 sqrdmlah",
            [0x20, 0x70, 0x82, 0x44],
            IsaFeature::ArmSve2,
        ),
        (
            "sve2 mul unpred",
            [0x20, 0x60, 0xa2, 0x04],
            IsaFeature::ArmSve2,
        ),
        ("sve2 smulh", [0x20, 0x68, 0xa2, 0x04], IsaFeature::ArmSve2),
        ("sve2 umulh", [0x20, 0x6c, 0xa2, 0x04], IsaFeature::ArmSve2),
        (
            "sve2 mla idx",
            [0x20, 0x08, 0xa2, 0x44],
            IsaFeature::ArmSve2,
        ),
        (
            "sve2 histcnt",
            [0x20, 0xc0, 0xa2, 0x45],
            IsaFeature::ArmSve2,
        ),
        ("sve2 match", [0x00, 0x84, 0x21, 0x45], IsaFeature::ArmSve2),
        ("sve2 sri", [0x20, 0xf0, 0x5f, 0x45], IsaFeature::ArmSve2),
        ("sve2 sli", [0x20, 0xf4, 0x41, 0x45], IsaFeature::ArmSve2),
        ("sve2 adclb", [0x20, 0xd0, 0x02, 0x45], IsaFeature::ArmSve2),
        (
            "sve2 whilewr",
            [0x00, 0x30, 0xa1, 0x25],
            IsaFeature::ArmSve2,
        ),
        (
            "sve2 whilerw",
            [0x10, 0x30, 0xa1, 0x25],
            IsaFeature::ArmSve2,
        ),
    ];

    let mut covered = std::collections::BTreeSet::new();
    for &(name, raw, expected) in cases {
        let insn = decode_one_aarch64(&raw);
        assert!(!insn.invalid, "{name} decoded as invalid");
        assert_eq!(insn.len, 4, "{name} wrong length");
        assert_eq!(
            insn.feature,
            expected,
            "{name} (0x{:08x}) misclassified as {:?} ({})",
            u32::from_le_bytes(raw),
            insn.feature,
            insn.mnemonic
        );
        covered.insert(expected);
    }

    // Confirm all 17 AArch64 feature classes were exercised.
    assert_eq!(covered.len(), 17);
}

#[test]
fn handles_short_tails_without_panicking() {
    for slice in [
        &[][..],
        &[0x1f][..],
        &[0x1f, 0x20][..],
        &[0x1f, 0x20, 0x03][..],
    ] {
        let d = decode_one_aarch64(slice);
        assert!(d.invalid);
        assert_eq!(d.len as usize, slice.len());
        assert_eq!(d.feature, IsaFeature::Armv8Base);
    }
}
