use crate::decoder::DecodedInsn;
use crate::isa::IsaFeature;

const FLAG_SVE: u8 = 1 << 0;
const FLAG_SYS_PAUTH_CRC: u8 = 1 << 1;
const FLAG_LSE_RCPC: u8 = 1 << 2;
const FLAG_CRYPTO: u8 = 1 << 3;
const FLAG_SIMD_FP: u8 = 1 << 4;

/// Top-byte (`bytes[3]`) prefilter table for AArch64 instructions.
/// `0` guarantees `IsaFeature::Armv8Base` with zero mask comparisons (210 of 256 top bytes).
pub(crate) const A64_TOP_BYTE_FLAGS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut top = 0usize;
    while top < 256 {
        let b = top as u8;
        let mut flags = 0u8;
        if (b & 0x1E) == 0x04 {
            flags |= FLAG_SVE;
        }
        if matches!(b, 0xD5 | 0xD6 | 0xD7 | 0xDA | 0x1A | 0x9A) {
            flags |= FLAG_SYS_PAUTH_CRC;
        }
        if (b & 0x3F) == 0x08 || (b & 0x3F) == 0x38 {
            flags |= FLAG_LSE_RCPC;
        }
        if matches!(b, 0x0E | 0x4E | 0x5E | 0xCE) {
            flags |= FLAG_CRYPTO;
        }
        if matches!(
            b,
            0x0E | 0x2E
                | 0x4E
                | 0x6E
                | 0x5E
                | 0x7E
                | 0x0F
                | 0x2F
                | 0x4F
                | 0x6F
                | 0x5F
                | 0x7F
                | 0x1E
                | 0x9E
                | 0x1F
        ) {
            flags |= FLAG_SIMD_FP;
        }
        t[top] = flags;
        top += 1;
    }
    t
};

#[inline(always)]
fn a64(feature: IsaFeature, mnemonic: &'static str) -> DecodedInsn {
    DecodedInsn {
        len: 4,
        feature,
        mnemonic,
        invalid: false,
    }
}

/// Decodes a single 32-bit little-endian AArch64 (A64) instruction and classifies its required ISA extension.
///
/// Short `< 4`-byte tails are consumed safely without panicking as a recovery step.
#[inline]
pub fn decode_one_aarch64(bytes: &[u8]) -> DecodedInsn {
    if bytes.len() < 4 {
        return DecodedInsn {
            len: bytes.len() as u8,
            feature: IsaFeature::Armv8Base,
            mnemonic: "<tail>",
            invalid: true,
        };
    }

    let flags = A64_TOP_BYTE_FLAGS[bytes[3] as usize];
    if flags == 0 {
        return a64(IsaFeature::Armv8Base, "a64");
    }

    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    // 1. SVE / SVE2 exclusive top-level encoding space (op0 = bits[28:25] == 0b0010).
    if (flags & FLAG_SVE) != 0 {
        return classify_sve(w);
    }

    // 2-4. HINT (BTI/PAUTH), PAUTH branches/PAC/AUT/XPAC/PACGA, and CRC32.
    if (flags & FLAG_SYS_PAUTH_CRC) != 0 {
        if (w & 0xFFFF_F01F) == 0xD503_201F {
            let imm7 = (w >> 5) & 0x7F;
            return match imm7 {
                32 | 34 | 36 | 38 => a64(IsaFeature::ArmBti, "bti"),
                7 | 8 | 10 | 12 | 14 | 24..=31 => a64(IsaFeature::ArmPauth, "pauth-hint"),
                _ => a64(IsaFeature::Armv8Base, "hint"),
            };
        }

        if (w & 0xFE1F_0000) == 0xD61F_0000 {
            if matches!(w, 0xD65F_0BFF | 0xD65F_0FFF | 0xD69F_0BFF | 0xD69F_0FFF) {
                return a64(IsaFeature::ArmPauth, "retaa/b");
            }
            if (w & 0xFFDF_FB1F) == 0xD61F_081F {
                return a64(IsaFeature::ArmPauth, "braaz/blraaz");
            }
            if (w & 0xFFDF_FC00) == 0xD71F_0800 {
                return a64(IsaFeature::ArmPauth, "braa/blraa");
            }
            return a64(IsaFeature::Armv8Base, "br/ret");
        }

        if (w & 0xFFFF_8000) == 0xDAC1_0000 {
            let op5 = (w >> 10) & 0x1F;
            let rn = (w >> 5) & 0x1F;
            if op5 <= 7 {
                return a64(IsaFeature::ArmPauth, if op5 < 4 { "pac" } else { "aut" });
            }
            if (8..=15).contains(&op5) && rn == 31 {
                return a64(IsaFeature::ArmPauth, if op5 < 12 { "pacz" } else { "autz" });
            }
            if matches!(op5, 16 | 17) && rn == 31 {
                return a64(IsaFeature::ArmPauth, "xpac");
            }
        }

        if (w & 0xFFE0_FC00) == 0x9AC0_3000 {
            return a64(IsaFeature::ArmPauth, "pacga");
        }

        if (w & 0x7FE0_E000) == 0x1AC0_4000 {
            let sf = (w >> 31) & 1;
            let sz = (w >> 10) & 3;
            if (sf == 0 && sz <= 2) || (sf == 1 && sz == 3) {
                let is_c = ((w >> 12) & 1) != 0;
                return a64(IsaFeature::ArmCrc32, if is_c { "crc32c" } else { "crc32" });
            }
        }

        return a64(IsaFeature::Armv8Base, "a64");
    }

    // 5. LSE atomics (CAS, CASP, LDADD..LDUMIN, SWP), RCPC (LDAPR*), and PAUTH (LDRAA/LDRAB).
    if (flags & FLAG_LSE_RCPC) != 0 {
        if (w & 0x3FA0_7C00) == 0x08A0_7C00 {
            return a64(IsaFeature::ArmLse, "cas");
        }
        if (w & 0xBFA0_7C00) == 0x0820_7C00 {
            return a64(IsaFeature::ArmLse, "casp");
        }
        if (w & 0x3FFF_FC00) == 0x38BF_C000 {
            return a64(IsaFeature::ArmRcpc, "ldapr");
        }
        if (w & 0x3F20_8C00) == 0x3820_0000 {
            return a64(IsaFeature::ArmLse, "ldatomic");
        }
        if (w & 0x3F20_FC00) == 0x3820_8000 {
            return a64(IsaFeature::ArmLse, "swp");
        }
        if (w & 0xFF20_0400) == 0xF820_0400 {
            return a64(IsaFeature::ArmPauth, "ldraa/b");
        }
        return a64(IsaFeature::Armv8Base, "a64");
    }

    // 6. Cryptographic extensions: AES, 64-bit PMULL, SHA1/SHA256/SHA512, SHA3.
    if (flags & FLAG_CRYPTO) != 0 {
        if (w & 0xFFFF_CC00) == 0x4E28_4800 {
            let name = match (w >> 12) & 3 {
                0 => "aese",
                1 => "aesd",
                2 => "aesmc",
                _ => "aesimc",
            };
            return a64(IsaFeature::ArmAes, name);
        }
        if (w & 0xBFE0_FC00) == 0x0EE0_E000 {
            return a64(IsaFeature::ArmPmull, "pmull");
        }
        if (w & 0xFFE0_8C00) == 0x5E00_0000 && ((w >> 12) & 7) <= 6 {
            return a64(IsaFeature::ArmSha2, "sha1/256");
        }
        if (w & 0xFFFF_CC00) == 0x5E28_0800 && ((w >> 12) & 3) <= 2 {
            return a64(IsaFeature::ArmSha2, "sha1/256");
        }
        if (w & 0xFFE0_F000) == 0xCE60_8000 && ((w >> 10) & 3) <= 2 {
            return a64(IsaFeature::ArmSha2, "sha512");
        }
        if (w & 0xFFFF_FC00) == 0xCEC0_8000 {
            return a64(IsaFeature::ArmSha2, "sha512su0");
        }
        if (w & 0xFFE0_8000) == 0xCE00_0000 {
            return a64(IsaFeature::ArmSha3, "eor3");
        }
        if (w & 0xFFE0_8000) == 0xCE20_0000 {
            return a64(IsaFeature::ArmSha3, "bcax");
        }
        if (w & 0xFFE0_FC00) == 0xCE60_8C00 {
            return a64(IsaFeature::ArmSha3, "rax1");
        }
        if (w & 0xFFE0_0000) == 0xCE80_0000 {
            return a64(IsaFeature::ArmSha3, "xar");
        }
        if (flags & FLAG_SIMD_FP) == 0 {
            return a64(IsaFeature::Armv8Base, "a64");
        }
    }

    // 7-11. BF16, I8MM, DOTPROD, RDM, FP16.
    classify_simd_fp(w)
}

fn classify_simd_fp(w: u32) -> DecodedInsn {
    // 7. BFloat16 (BF16): BFDOT, BFMMLA, BFMLALB/T, BFCVT, BFCVTN/2.
    if (w & 0xFFFF_FC00) == 0x1E63_4000 {
        return a64(IsaFeature::ArmBf16, "bfcvt");
    }
    if (w & 0xBFFF_FC00) == 0x0EA1_6800 {
        return a64(IsaFeature::ArmBf16, "bfcvtn");
    }
    if (w & 0xBFE0_FC00) == 0x2E40_FC00 || (w & 0xBFC0_F400) == 0x0F40_F000 {
        return a64(IsaFeature::ArmBf16, "bfdot");
    }
    if (w & 0xFFE0_FC00) == 0x6E40_EC00 {
        return a64(IsaFeature::ArmBf16, "bfmmla");
    }
    if (w & 0xBFE0_FC00) == 0x2EC0_FC00 || (w & 0xBFC0_F400) == 0x0FC0_F000 {
        return a64(IsaFeature::ArmBf16, "bfmlal");
    }

    // 8. Int8 Matrix Multiply (I8MM): SMMLA, UMMLA, USMMLA, USDOT, SUDOT.
    if (w & 0xFFE0_FC00) == 0x4E80_A400 {
        return a64(IsaFeature::ArmI8mm, "smmla");
    }
    if (w & 0xFFE0_FC00) == 0x6E80_A400 {
        return a64(IsaFeature::ArmI8mm, "ummla");
    }
    if (w & 0xFFE0_FC00) == 0x4E80_AC00 {
        return a64(IsaFeature::ArmI8mm, "usmmla");
    }
    if (w & 0xBFE0_FC00) == 0x0E80_9C00 || (w & 0xBFC0_F400) == 0x0F80_F000 {
        return a64(IsaFeature::ArmI8mm, "usdot");
    }
    if (w & 0xBFC0_F400) == 0x0F00_F000 {
        return a64(IsaFeature::ArmI8mm, "sudot");
    }

    // 9. Dot Product (DOTPROD): SDOT, UDOT (vector and indexed).
    if (w & 0x9FE0_FC00) == 0x0E80_9400 || (w & 0x9FC0_F400) == 0x0F80_E000 {
        let is_u = ((w >> 29) & 1) != 0;
        return a64(IsaFeature::ArmDotprod, if is_u { "udot" } else { "sdot" });
    }

    // 10. Rounding Double Multiply-Accumulate (RDM): SQRDMLAH / SQRDMLSH (vec/scalar, 3-same/indexed).
    let size = (w >> 22) & 3;
    if matches!(size, 1 | 2) {
        if (w & 0xBF20_F400) == 0x2E00_8400 || (w & 0xFF20_F400) == 0x7E00_8400 {
            let is_sub = ((w >> 11) & 1) != 0;
            return a64(
                IsaFeature::ArmRdm,
                if is_sub { "sqrdmlsh" } else { "sqrdmlah" },
            );
        }
        if (w & 0xBF00_D400) == 0x2F00_D000 || (w & 0xFF00_D400) == 0x7F00_D000 {
            let is_sub = ((w >> 13) & 1) != 0;
            return a64(
                IsaFeature::ArmRdm,
                if is_sub { "sqrdmlsh" } else { "sqrdmlah" },
            );
        }
    }

    // 11. Half-Precision Floating-Point Arithmetic (FEAT_FP16), excluding baseline FCVT S/D<-H.
    if (w & 0x7FC0_0000) == 0x1EC0_0000
        && (w & 0xFFFF_FC00) != 0x1EE2_4000
        && (w & 0xFFFF_FC00) != 0x1EE2_C000
    {
        return a64(IsaFeature::ArmFp16, "fp16-scalar");
    }
    if (w & 0xFFC0_0000) == 0x1FC0_0000 {
        return a64(IsaFeature::ArmFp16, "fmadd-h");
    }
    if (w & 0x9F60_C400) == 0x0E40_0400 || (w & 0xDF60_C400) == 0x5E40_0400 {
        return a64(IsaFeature::ArmFp16, "fp16-vec");
    }
    if (w & 0x9F7E_0C00) == 0x0E78_0800 || (w & 0xDF7E_0C00) == 0x5E78_0800 {
        return a64(IsaFeature::ArmFp16, "fp16-misc");
    }
    if ((w & 0xBFC0_7400) == 0x0F00_1000 && matches!((w >> 12) & 0xF, 0x1 | 0x5 | 0x9))
        || (w & 0xBFC0_F400) == 0x2F00_9000
        || ((w & 0xFFC0_7400) == 0x5F00_1000 && matches!((w >> 12) & 0xF, 0x1 | 0x5 | 0x9))
        || (w & 0xFFC0_F400) == 0x7F00_9000
    {
        return a64(IsaFeature::ArmFp16, "fp16-idx");
    }

    a64(IsaFeature::Armv8Base, "a64")
}

fn classify_sve(w: u32) -> DecodedInsn {
    // SVE2 primary encoding block (0x44 / 0x45), keeping SVE1 SDOT/UDOT in ArmSve.
    if (w & 0xFE00_0000) == 0x4400_0000 {
        // SVE1 SDOT / UDOT (vector and indexed): bits[15:11] == 00000 in 0x4480.. / 0x44A0..
        if (w & 0xFF80_F800) == 0x4480_0000 || (w & 0xFFA0_F800) == 0x44A0_0000 {
            return a64(IsaFeature::ArmSve, "sve-dot");
        }
        return a64(IsaFeature::ArmSve2, "sve2");
    }

    // SVE2 bitwise ternary (EOR3, BCAX, BSL*, XAR) and unpredicated MUL/PMUL/SMULH/UMULH/SQDMULH in 0x04.
    if (w & 0xFF20_FC00) == 0x0420_3800
        || (w & 0xFF20_FC00) == 0x0420_3C00
        || (w & 0xFF00_FC00) == 0x0400_3400
    {
        return a64(IsaFeature::ArmSve2, "sve2-bit");
    }
    if (w & 0xFF20_E000) == 0x0420_6000 {
        return a64(IsaFeature::ArmSve2, "sve2-mul");
    }

    // SVE2 WHILEWR / WHILERW in 0x25.
    if (w & 0xFF20_FC00) == 0x2520_3000 {
        return a64(IsaFeature::ArmSve2, "sve2-while");
    }

    a64(IsaFeature::ArmSve, "sve")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_byte_prefilter_never_drops_any_known_extension_encoding() {
        // Verify that every top byte where A64_TOP_BYTE_FLAGS == 0 cannot match any
        // non-baseline mask in decode_one_aarch64 across a broad deterministic sweep.
        let mut zero_count = 0usize;
        let mut state: u64 = 0xA640_1234_5678_9ABC;
        for (top, &flags) in A64_TOP_BYTE_FLAGS.iter().enumerate() {
            if flags == 0 {
                zero_count += 1;
            }
            for sample in 0..64u32 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let low = match sample {
                    0 => 0x0000_0000,
                    1 => 0x00FF_FFFF,
                    2 => 0x00C0_0000,
                    3 => 0x0028_4800,
                    4 => 0x0003_241F,
                    5 => 0x001F_0BFF,
                    6 => 0x00A0_7C00,
                    7 => 0x00BF_C000,
                    8 => 0x0020_0400,
                    9 => 0x0080_A400,
                    10 => 0x0040_EC00,
                    11 => 0x0063_4000,
                    _ => (state as u32) & 0x00FF_FFFF,
                };
                let w = ((top as u32) << 24) | low;
                let dec = decode_one_aarch64(&w.to_le_bytes());
                assert_eq!(dec.len, 4);
                assert!(!dec.invalid);
                if flags == 0 {
                    assert_eq!(dec.feature, IsaFeature::Armv8Base);
                    // Double-check against direct SVE / CRC / LSE / FP16 / Crypto masks:
                    assert_ne!(w & 0x1E00_0000, 0x0400_0000);
                    assert_ne!(w & 0xFFFF_F01F, 0xD503_201F);
                    assert_ne!(w & 0xFE1F_0000, 0xD61F_0000);
                    assert_ne!(w & 0xFFFF_8000, 0xDAC1_0000);
                    assert_ne!(w & 0xFFE0_FC00, 0x9AC0_3000);
                    assert_ne!(w & 0x7FE0_E000, 0x1AC0_4000);
                    assert_ne!(w & 0x3FA0_7C00, 0x08A0_7C00);
                    assert_ne!(w & 0x3F20_8C00, 0x3820_0000);
                    assert_ne!(w & 0x3FFF_FC00, 0x38BF_C000);
                    assert_ne!(w & 0xFF20_0400, 0xF820_0400);
                    assert_ne!(w & 0x7FC0_0000, 0x1EC0_0000);
                    assert_ne!(w & 0xFFC0_0000, 0x1FC0_0000);
                }
            }
        }
        assert!(
            zero_count >= 200,
            "expected at least 200 guaranteed-baseline top bytes, got {zero_count}"
        );
    }
}
