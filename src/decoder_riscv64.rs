use crate::decoder::DecodedInsn;
use crate::isa::IsaFeature;

/// Compile-time lookup table over 7-bit RISC-V 32-bit major opcodes (`bytes[0] & 0x7F`).
/// `false` guarantees `IsaFeature::RiscvBase` for 116 of 128 major opcodes without inspecting upper bytes.
pub(crate) const RV32_OPCODE_HAS_EXT: [bool; 128] = {
    let mut t = [false; 128];
    t[0x07] = true; // LOAD-FP (Zfh flh, V vector loads)
    t[0x13] = true; // OP-IMM (Zbb, Zbs, Zknd, Zkne, Zknh)
    t[0x1B] = true; // OP-IMM-32 (Zba slli.uw, Zbb *w)
    t[0x27] = true; // STORE-FP (Zfh fsh, V vector stores)
    t[0x33] = true; // OP (Zba, Zbb, Zbc, Zbs, Zicond, Zknd, Zkne)
    t[0x3B] = true; // OP-32 (Zba *.uw, Zbb zext.h/rolw/rorw)
    t[0x43] = true; // MADD (Zfh fmadd.h)
    t[0x47] = true; // MSUB (Zfh fmsub.h)
    t[0x4B] = true; // NMSUB (Zfh fnmsub.h)
    t[0x4F] = true; // NMADD (Zfh fnmadd.h)
    t[0x53] = true; // OP-FP (Zfh arithmetic/converts/moves)
    t[0x57] = true; // OP-V (RVV 1.0 vector ALU/config)
    t
};

/// Compile-time 256-entry fast-step table keyed by the first instruction byte (`win[0]`):
/// - `2`: guaranteed baseline 16-bit compressed instruction (all Quadrant 10 encodings).
/// - `4`: guaranteed baseline 32-bit instruction (116 of 128 major opcodes, excluding `0x1F` long markers).
/// - `0`: requires inspecting upper bytes (`Q0`/`Q1` 16-bit `Zcb` check, 12 RV32 extension opcodes, or >=48-bit).
pub(crate) const RV_B0_FAST_STEP: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let q = b & 0x03;
        if q == 0x02 {
            t[b] = 2;
        } else if q == 0x03 && (b & 0x1F) != 0x1F && !RV32_OPCODE_HAS_EXT[b & 0x7F] {
            t[b] = 4;
        }
        b += 1;
    }
    t
};

/// Fast-path decoder for guaranteed-baseline 16-bit RVC and 32-bit RV64GC instructions.
///
/// Returns `2` or `4` if and only if `decode_one_riscv64(win)` is guaranteed to return
/// `DecodedInsn { len: 2 | 4, feature: IsaFeature::RiscvBase, invalid: false, .. }`.
/// Returns `0` for all extension encodings, reserved/long encodings, or ambiguous sites.
#[inline(always)]
pub(crate) fn decode_fast_baseline_rv64(win: &[u8; 4]) -> usize {
    let b0 = win[0];
    let step = RV_B0_FAST_STEP[b0 as usize];
    if step != 0 {
        return step as usize;
    }

    let b1 = win[1];
    match b0 & 0x03 {
        // Quadrant 00: Zcb occupies only bits[15:13] == 0b100 (b1 & 0xE0 == 0x80).
        0x00 => {
            if (b1 & 0xE0) != 0x80 {
                2
            } else {
                0
            }
        }
        // Quadrant 01: Zcb occupies only bits[15:10] == 0b100111 (b1 & 0xFC == 0x9C).
        0x01 => {
            if (b1 & 0xFC) != 0x9C {
                2
            } else {
                0
            }
        }
        // Standard 32-bit instructions in one of the 12 extension major opcodes.
        _ if (b0 & 0x1F) != 0x1F => {
            let op = b0 & 0x7F;
            let b3 = win[3];
            match op {
                // OP-IMM (0x13): only funct3 in {1, 5} ((b1 & 0x30) == 0x10) has extensions;
                // funct6 == 0x00 (slli/srli) or 0x10 (srai) is always baseline.
                0x13 => {
                    if (b1 & 0x30) != 0x10 || (b3 & 0xFC) == 0x00 || (b3 & 0xFC) == 0x40 {
                        4
                    } else {
                        0
                    }
                }
                // OP (0x33): funct7 == 0x00 (RV64I) or 0x01 (RV64M) -> b3 <= 0x03;
                // funct7 == 0x20 with funct3 == 0 (sub) or 5 (sra) is also baseline.
                0x33 => {
                    let f3 = (b1 >> 4) & 0x7;
                    if b3 <= 0x03 || ((b3 & 0xFE) == 0x40 && (f3 == 0 || f3 == 5)) {
                        4
                    } else {
                        0
                    }
                }
                // OP-IMM-32 (0x1B): addiw (f3==0) or baseline shifts (funct7 in {0x00, 0x20}).
                0x1B => {
                    if (b1 & 0x30) != 0x10 || b3 <= 0x01 || (b3 & 0xFE) == 0x40 {
                        4
                    } else {
                        0
                    }
                }
                // OP-32 (0x3B): RV64I/M 32-bit ops (funct7 in {0x00, 0x01, 0x20}).
                0x3B => {
                    if b3 <= 0x03 || (b3 & 0xFE) == 0x40 {
                        4
                    } else {
                        0
                    }
                }
                // LOAD-FP (0x07) & STORE-FP (0x27): widths 2/3/4 (flw/fld/flq, fsw/fsd/fsq) are baseline.
                0x07 | 0x27 => {
                    let f3 = (b1 >> 4) & 0x7;
                    if (2..=4).contains(&f3) {
                        4
                    } else {
                        0
                    }
                }
                // MADD/MSUB/NMSUB/NMADD: fmt != 2 (H) is baseline scalar FP.
                0x43 | 0x47 | 0x4B | 0x4F => {
                    if ((b3 >> 1) & 0x3) != 2 {
                        4
                    } else {
                        0
                    }
                }
                // OP-FP (0x53): fmt != 2 and funct5 != 0x08 (fcvt) is always baseline.
                0x53 => {
                    let fmt = (b3 >> 1) & 0x3;
                    let funct5 = (b3 >> 3) & 0x1F;
                    if fmt != 2 && funct5 != 0x08 {
                        4
                    } else {
                        0
                    }
                }
                _ => 0,
            }
        }
        _ => 0,
    }
}

#[inline(always)]
fn rv_insn(len: u8, feature: IsaFeature, mnemonic: &'static str) -> DecodedInsn {
    DecodedInsn {
        len,
        feature,
        mnemonic,
        invalid: false,
    }
}

#[inline(always)]
fn rv_tail(len: usize, mnemonic: &'static str) -> DecodedInsn {
    DecodedInsn {
        len: len as u8,
        feature: IsaFeature::RiscvBase,
        mnemonic,
        invalid: true,
    }
}

/// Decodes a single variable-length little-endian RISC-V 64 instruction (16-bit RVC/Zcb,
/// standard 32-bit RV64, or reserved 48/64-bit encoding) and classifies its required ISA extension.
///
/// Always advances by 2 bytes on compressed instructions, 4 bytes on standard 32-bit instructions,
/// and never panics on truncated tails or unaligned/reserved bytes.
#[inline]
pub fn decode_one_riscv64(bytes: &[u8]) -> DecodedInsn {
    if bytes.len() < 2 {
        return rv_tail(bytes.len(), "<tail>");
    }

    let b0 = bytes[0];
    // 16-bit compressed instruction (quadrants 00, 01, 10: lowest two bits != 0b11).
    if (b0 & 0x03) != 0x03 {
        let hw = u16::from_le_bytes([b0, bytes[1]]);
        return classify_rvc16(hw);
    }

    // Standard 32-bit instruction: bits[1:0] == 0b11 and bits[4:2] != 0b111.
    if (b0 & 0x1F) != 0x1F {
        if bytes.len() < 4 {
            return rv_tail(bytes.len(), "<tail>");
        }
        let op = (b0 & 0x7F) as usize;
        if !RV32_OPCODE_HAS_EXT[op] {
            return rv_insn(4, IsaFeature::RiscvBase, "rv64");
        }
        let w = u32::from_le_bytes([b0, bytes[1], bytes[2], bytes[3]]);
        return classify_rv32(op as u8, w);
    }

    // Longer RISC-V encoding formats per Unprivileged ISA Spec Section 1.5:
    //   bits[5:0] == 0b011111 -> 48-bit (6 bytes)
    //   bits[6:0] == 0b0111111 -> 64-bit (8 bytes)
    //   bits[6:0] == 0b1111111 -> >= 80-bit or 0xFFFF data; step 2 bytes to preserve alignment.
    if (b0 & 0x3F) == 0x1F {
        if bytes.len() < 6 {
            return rv_tail(bytes.len(), "<tail>");
        }
        return rv_insn(6, IsaFeature::RiscvBase, "rv48");
    }
    if (b0 & 0x7F) == 0x3F {
        if bytes.len() < 8 {
            return rv_tail(bytes.len(), "<tail>");
        }
        return rv_insn(8, IsaFeature::RiscvBase, "rv64-long");
    }
    rv_tail(2, "<invalid>")
}

#[inline]
fn classify_rvc16(hw: u16) -> DecodedInsn {
    // Zcb Quadrant 00 loads/stores: funct3 == 0b100 (previously reserved in C).
    if (hw & 0xE003) == 0x8000 {
        let sub = (hw >> 10) & 0x7;
        return match sub {
            0 => rv_insn(2, IsaFeature::RiscvZcb, "c.lbu"),
            1 => {
                let mnem = if (hw & 0x0040) == 0 { "c.lhu" } else { "c.lh" };
                rv_insn(2, IsaFeature::RiscvZcb, mnem)
            }
            2 => rv_insn(2, IsaFeature::RiscvZcb, "c.sb"),
            3 if (hw & 0x0040) == 0 => rv_insn(2, IsaFeature::RiscvZcb, "c.sh"),
            _ => rv_insn(2, IsaFeature::RiscvBase, "rvc"),
        };
    }

    // Zcb Quadrant 01 register-register/unary ops: bits[15:10] == 0b100111, q == 0b01.
    // Note: bits[6:5] == 0b00 is baseline c.subw, bits[6:5] == 0b01 is baseline c.addw.
    if (hw & 0xFC03) == 0x9C01 {
        let op2 = (hw >> 5) & 0x3;
        if op2 == 2 {
            return rv_insn(2, IsaFeature::RiscvZcb, "c.mul");
        }
        if op2 == 3 {
            let unary = (hw >> 2) & 0x7;
            return match unary {
                0 => rv_insn(2, IsaFeature::RiscvZcb, "c.zext.b"),
                1 => rv_insn(2, IsaFeature::RiscvZcb, "c.sext.b"),
                2 => rv_insn(2, IsaFeature::RiscvZcb, "c.zext.h"),
                3 => rv_insn(2, IsaFeature::RiscvZcb, "c.sext.h"),
                4 => rv_insn(2, IsaFeature::RiscvZcb, "c.zext.w"),
                5 => rv_insn(2, IsaFeature::RiscvZcb, "c.not"),
                _ => rv_insn(2, IsaFeature::RiscvBase, "rvc"),
            };
        }
    }

    rv_insn(2, IsaFeature::RiscvBase, "rvc")
}

#[inline]
fn classify_rv32(op: u8, w: u32) -> DecodedInsn {
    let funct3 = (w >> 12) & 0x7;
    let rs2 = (w >> 20) & 0x1F;
    let funct7 = (w >> 25) & 0x7F;
    let funct6 = (w >> 26) & 0x3F;
    let imm12 = (w >> 20) & 0xFFF;

    match op {
        // LOAD-FP (0x07) and STORE-FP (0x27):
        //   width 001 -> Zfh (flh / fsh)
        //   width 010/011/100 -> baseline scalar flw/fld/flq and fsw/fsd/fsq
        //   width 000/101/110/111 -> RVV 1.0 vector loads/stores (vle*/vse*/vlse*/vluxei*/vl*r.v)
        0x07 => match funct3 {
            1 => rv_insn(4, IsaFeature::RiscvZfh, "flh"),
            0 | 5 | 6 | 7 => rv_insn(4, IsaFeature::RiscvV, "vload"),
            _ => rv_insn(4, IsaFeature::RiscvBase, "fload"),
        },
        0x27 => match funct3 {
            1 => rv_insn(4, IsaFeature::RiscvZfh, "fsh"),
            0 | 5 | 6 | 7 => rv_insn(4, IsaFeature::RiscvV, "vstore"),
            _ => rv_insn(4, IsaFeature::RiscvBase, "fstore"),
        },

        // OP-IMM (0x13)
        0x13 => match funct3 {
            1 => match imm12 {
                0x600 => rv_insn(4, IsaFeature::RiscvZbb, "clz"),
                0x601 => rv_insn(4, IsaFeature::RiscvZbb, "ctz"),
                0x602 => rv_insn(4, IsaFeature::RiscvZbb, "cpop"),
                0x604 => rv_insn(4, IsaFeature::RiscvZbb, "sext.b"),
                0x605 => rv_insn(4, IsaFeature::RiscvZbb, "sext.h"),
                0x300 => rv_insn(4, IsaFeature::RiscvZknd, "aes64im"),
                0x100 => rv_insn(4, IsaFeature::RiscvZknh, "sha256sum0"),
                0x101 => rv_insn(4, IsaFeature::RiscvZknh, "sha256sum1"),
                0x102 => rv_insn(4, IsaFeature::RiscvZknh, "sha256sig0"),
                0x103 => rv_insn(4, IsaFeature::RiscvZknh, "sha256sig1"),
                0x104 => rv_insn(4, IsaFeature::RiscvZknh, "sha512sum0"),
                0x105 => rv_insn(4, IsaFeature::RiscvZknh, "sha512sum1"),
                0x106 => rv_insn(4, IsaFeature::RiscvZknh, "sha512sig0"),
                0x107 => rv_insn(4, IsaFeature::RiscvZknh, "sha512sig1"),
                _ => {
                    if (imm12 & 0xFF0) == 0x310 && (imm12 & 0x00F) <= 0xA {
                        rv_insn(4, IsaFeature::RiscvZkne, "aes64ks1i")
                    } else {
                        match funct6 {
                            0x0A => rv_insn(4, IsaFeature::RiscvZbs, "bseti"),
                            0x12 => rv_insn(4, IsaFeature::RiscvZbs, "bclri"),
                            0x1A => rv_insn(4, IsaFeature::RiscvZbs, "binvi"),
                            _ => rv_insn(4, IsaFeature::RiscvBase, "op-imm"),
                        }
                    }
                }
            },
            5 => match imm12 {
                0x287 => rv_insn(4, IsaFeature::RiscvZbb, "orc.b"),
                0x6B8 => rv_insn(4, IsaFeature::RiscvZbb, "rev8"),
                _ => match funct6 {
                    0x18 => rv_insn(4, IsaFeature::RiscvZbb, "rori"),
                    0x12 => rv_insn(4, IsaFeature::RiscvZbs, "bexti"),
                    _ => rv_insn(4, IsaFeature::RiscvBase, "op-imm"),
                },
            },
            _ => rv_insn(4, IsaFeature::RiscvBase, "op-imm"),
        },

        // OP-IMM-32 (0x1B)
        0x1B => match funct3 {
            1 => match imm12 {
                0x600 => rv_insn(4, IsaFeature::RiscvZbb, "clzw"),
                0x601 => rv_insn(4, IsaFeature::RiscvZbb, "ctzw"),
                0x602 => rv_insn(4, IsaFeature::RiscvZbb, "cpopw"),
                _ if funct6 == 0x02 => rv_insn(4, IsaFeature::RiscvZba, "slli.uw"),
                _ => rv_insn(4, IsaFeature::RiscvBase, "op-imm-32"),
            },
            5 if funct7 == 0x30 => rv_insn(4, IsaFeature::RiscvZbb, "roriw"),
            _ => rv_insn(4, IsaFeature::RiscvBase, "op-imm-32"),
        },

        // OP (0x33)
        0x33 => match (funct7, funct3) {
            (0x10, 2) => rv_insn(4, IsaFeature::RiscvZba, "sh1add"),
            (0x10, 4) => rv_insn(4, IsaFeature::RiscvZba, "sh2add"),
            (0x10, 6) => rv_insn(4, IsaFeature::RiscvZba, "sh3add"),
            (0x20, 4) => rv_insn(4, IsaFeature::RiscvZbb, "xnor"),
            (0x20, 6) => rv_insn(4, IsaFeature::RiscvZbb, "orn"),
            (0x20, 7) => rv_insn(4, IsaFeature::RiscvZbb, "andn"),
            (0x05, 1) => rv_insn(4, IsaFeature::RiscvZbc, "clmul"),
            (0x05, 2) => rv_insn(4, IsaFeature::RiscvZbc, "clmulr"),
            (0x05, 3) => rv_insn(4, IsaFeature::RiscvZbc, "clmulh"),
            (0x05, 4) => rv_insn(4, IsaFeature::RiscvZbb, "min"),
            (0x05, 5) => rv_insn(4, IsaFeature::RiscvZbb, "minu"),
            (0x05, 6) => rv_insn(4, IsaFeature::RiscvZbb, "max"),
            (0x05, 7) => rv_insn(4, IsaFeature::RiscvZbb, "maxu"),
            (0x30, 1) => rv_insn(4, IsaFeature::RiscvZbb, "rol"),
            (0x30, 5) => rv_insn(4, IsaFeature::RiscvZbb, "ror"),
            (0x24, 1) => rv_insn(4, IsaFeature::RiscvZbs, "bclr"),
            (0x24, 5) => rv_insn(4, IsaFeature::RiscvZbs, "bext"),
            (0x34, 1) => rv_insn(4, IsaFeature::RiscvZbs, "binv"),
            (0x14, 1) => rv_insn(4, IsaFeature::RiscvZbs, "bset"),
            (0x07, 5) => rv_insn(4, IsaFeature::RiscvZicond, "czero.eqz"),
            (0x07, 7) => rv_insn(4, IsaFeature::RiscvZicond, "czero.nez"),
            (0x1D, 0) => rv_insn(4, IsaFeature::RiscvZknd, "aes64ds"),
            (0x1F, 0) => rv_insn(4, IsaFeature::RiscvZknd, "aes64dsm"),
            (0x19, 0) => rv_insn(4, IsaFeature::RiscvZkne, "aes64es"),
            (0x1B, 0) => rv_insn(4, IsaFeature::RiscvZkne, "aes64esm"),
            (0x3F, 0) => rv_insn(4, IsaFeature::RiscvZkne, "aes64ks2"),
            _ => rv_insn(4, IsaFeature::RiscvBase, "op"),
        },

        // OP-32 (0x3B)
        0x3B => match (funct7, funct3) {
            (0x04, 0) => rv_insn(4, IsaFeature::RiscvZba, "add.uw"),
            (0x04, 4) if rs2 == 0 => rv_insn(4, IsaFeature::RiscvZbb, "zext.h"),
            (0x10, 2) => rv_insn(4, IsaFeature::RiscvZba, "sh1add.uw"),
            (0x10, 4) => rv_insn(4, IsaFeature::RiscvZba, "sh2add.uw"),
            (0x10, 6) => rv_insn(4, IsaFeature::RiscvZba, "sh3add.uw"),
            (0x30, 1) => rv_insn(4, IsaFeature::RiscvZbb, "rolw"),
            (0x30, 5) => rv_insn(4, IsaFeature::RiscvZbb, "rorw"),
            _ => rv_insn(4, IsaFeature::RiscvBase, "op-32"),
        },

        // Fused FP multiply-add: MADD (0x43), MSUB (0x47), NMSUB (0x4B), NMADD (0x4F)
        0x43 | 0x47 | 0x4B | 0x4F => {
            let fmt = (w >> 25) & 0x3;
            if fmt == 2 {
                let mnem = match op {
                    0x43 => "fmadd.h",
                    0x47 => "fmsub.h",
                    0x4B => "fnmsub.h",
                    _ => "fnmadd.h",
                };
                rv_insn(4, IsaFeature::RiscvZfh, mnem)
            } else {
                rv_insn(4, IsaFeature::RiscvBase, "fmadd")
            }
        }

        // OP-FP (0x53): fmt == 0b10 (H), OR fcvt.{s,d,q}.h (funct5 == 0b01000 && rs2 == 0b00010)
        0x53 => {
            let fmt = (w >> 25) & 0x3;
            let funct5 = (w >> 27) & 0x1F;
            if fmt == 2 {
                rv_insn(4, IsaFeature::RiscvZfh, "op-fp.h")
            } else if funct5 == 0x08 && rs2 == 2 {
                rv_insn(4, IsaFeature::RiscvZfh, "fcvt.h")
            } else {
                rv_insn(4, IsaFeature::RiscvBase, "op-fp")
            }
        }

        // OP-V (0x57): exclusively RVV 1.0 vector config and arithmetic/mask/permute instructions
        0x57 => {
            let mnem = if funct3 == 7 { "vsetvl" } else { "rvv" };
            rv_insn(4, IsaFeature::RiscvV, mnem)
        }

        _ => rv_insn(4, IsaFeature::RiscvBase, "rv64"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rv32_opcode_table_marks_exact_12_extension_opcodes() {
        let count = RV32_OPCODE_HAS_EXT.iter().filter(|&&b| b).count();
        assert_eq!(count, 12);
        // Spot-check baseline-only opcodes never enter extension path
        for base_op in [
            0x03usize, 0x0F, 0x17, 0x23, 0x2F, 0x37, 0x63, 0x67, 0x6F, 0x73,
        ] {
            assert!(!RV32_OPCODE_HAS_EXT[base_op]);
        }
    }

    #[test]
    fn rvc16_fast_path_prefilter_never_drops_any_zcb_instruction() {
        let mut zcb_hits = 0usize;
        for hw in 0..=u16::MAX {
            if (hw & 0x03) == 0x03 {
                continue;
            }
            let raw = hw.to_le_bytes();
            let decoded = decode_one_riscv64(&raw);
            assert_eq!(decoded.len, 2);
            assert!(!decoded.invalid);
            let skipped = (hw & 0xE003) != 0x8000 && (hw & 0xFC03) != 0x9C01;
            if skipped {
                assert_eq!(
                    decoded.feature,
                    IsaFeature::RiscvBase,
                    "fast path dropped non-baseline 16-bit insn 0x{hw:04X}: {:?}",
                    decoded.feature
                );
            } else if decoded.feature == IsaFeature::RiscvZcb {
                zcb_hits += 1;
            }
        }
        assert!(
            zcb_hits > 0,
            "expected exhaustive 16-bit scan to find Zcb instructions"
        );
    }

    #[test]
    fn fast_baseline_rv64_matches_decode_one_exhaustively() {
        // 1. Exhaustive verification over all 65,536 16-bit halfwords (padded with two arbitrary upper bytes)
        for hw in 0..=u16::MAX {
            if (hw & 0x03) == 0x03 {
                continue;
            }
            let le = hw.to_le_bytes();
            let win = [le[0], le[1], 0x55, 0xAA];
            let fast = decode_fast_baseline_rv64(&win);
            let full = decode_one_riscv64(&win);
            if fast != 0 {
                assert_eq!(fast, 2, "16-bit fast step mismatch for 0x{hw:04X}");
                assert_eq!(full.len, 2);
                assert!(!full.invalid);
                assert_eq!(
                    full.feature,
                    IsaFeature::RiscvBase,
                    "fast_baseline_rv64 dropped non-baseline 16-bit 0x{hw:04X}: {:?}",
                    full.feature
                );
            }
        }

        // 2. Exhaustive verification over all 128 major opcodes x 8 funct3 x 256 upper bytes x key b2 patterns
        for op in 0u8..128 {
            if (op & 0x03) != 0x03 {
                continue;
            }
            for f3 in 0u8..8 {
                let b1 = f3 << 4;
                for b3 in 0u8..=255 {
                    for b2 in [0x00u8, 0x20, 0x70, 0x80] {
                        let win = [op, b1, b2, b3];
                        let fast = decode_fast_baseline_rv64(&win);
                        let full = decode_one_riscv64(&win);
                        if fast != 0 {
                            assert_eq!(
                                fast, full.len as usize,
                                "32-bit fast step mismatch for {win:02X?}"
                            );
                            assert!(!full.invalid, "fast path accepted invalid {win:02X?}");
                            assert_eq!(
                                full.feature,
                                IsaFeature::RiscvBase,
                                "fast_baseline_rv64 dropped extension {win:02X?}: {:?}",
                                full.feature
                            );
                        }
                    }
                }
            }
        }
    }
}
