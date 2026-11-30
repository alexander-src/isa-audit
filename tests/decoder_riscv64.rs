use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use isa_audit::decoder_riscv64::decode_one_riscv64;
use isa_audit::isa::{IsaFeature, TargetArch};

#[test]
fn decodes_all_12_riscv64_feature_classes_and_baseline_contrasts() {
    // Every 2-byte and 4-byte encoding below was verified against LLVM 23 `llvm-mc --triple=riscv64 --show-encoding`.
    let cases: &[(&str, &[u8], IsaFeature)] = &[
        // --- 1. RiscvBase (RV64GC: I, M, A, F, D, C) ---
        ("nop (c.nop)", &[0x01, 0x00], IsaFeature::RiscvBase),
        ("ret (c.jr ra)", &[0x82, 0x80], IsaFeature::RiscvBase),
        (
            "add x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "sub x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x40],
            IsaFeature::RiscvBase,
        ),
        (
            "addw x1, x2, x3",
            &[0xbb, 0x00, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "slli x1, x2, 5",
            &[0x93, 0x10, 0x51, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "srli x1, x2, 33",
            &[0x93, 0x50, 0x11, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "srai x1, x2, 33",
            &[0x93, 0x50, 0x11, 0x42],
            IsaFeature::RiscvBase,
        ),
        (
            "slliw x1, x2, 5",
            &[0x9b, 0x10, 0x51, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "srliw x1, x2, 5",
            &[0x9b, 0x50, 0x51, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "sraiw x1, x2, 5",
            &[0x9b, 0x50, 0x51, 0x40],
            IsaFeature::RiscvBase,
        ),
        (
            "sll x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "srl x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "sra x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x40],
            IsaFeature::RiscvBase,
        ),
        (
            "and x1, x2, x3",
            &[0xb3, 0x70, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "or x1, x2, x3",
            &[0xb3, 0x60, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "xor x1, x2, x3",
            &[0xb3, 0x40, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "mul x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "mulh x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "div x1, x2, x3",
            &[0xb3, 0x40, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "remu x1, x2, x3",
            &[0xb3, 0x70, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "mulw x1, x2, x3",
            &[0xbb, 0x00, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "divw x1, x2, x3",
            &[0xbb, 0x40, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "lr.d x1, (x2)",
            &[0xaf, 0x30, 0x01, 0x10],
            IsaFeature::RiscvBase,
        ),
        (
            "sc.d x1, x3, (x2)",
            &[0xaf, 0x30, 0x31, 0x18],
            IsaFeature::RiscvBase,
        ),
        (
            "amoadd.d x1, x3, (x2)",
            &[0xaf, 0x30, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "flw f1, 0(x2)",
            &[0x87, 0x20, 0x01, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "fld f1, 8(x3) (32-bit)",
            &[0x87, 0xb0, 0x81, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "fsw f1, 0(x2)",
            &[0x27, 0x20, 0x11, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "fsd f1, 8(x3) (32-bit)",
            &[0x27, 0xb4, 0x11, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "fadd.s f1, f2, f3",
            &[0xd3, 0x70, 0x31, 0x00],
            IsaFeature::RiscvBase,
        ),
        (
            "fadd.d f1, f2, f3",
            &[0xd3, 0x70, 0x31, 0x02],
            IsaFeature::RiscvBase,
        ),
        (
            "fmadd.s f1, f2, f3, f4",
            &[0xc3, 0x70, 0x31, 0x20],
            IsaFeature::RiscvBase,
        ),
        (
            "fmadd.d f1, f2, f3, f4",
            &[0xc3, 0x70, 0x31, 0x22],
            IsaFeature::RiscvBase,
        ),
        (
            "fcvt.s.d f1, f2",
            &[0xd3, 0x70, 0x11, 0x40],
            IsaFeature::RiscvBase,
        ),
        (
            "fcvt.d.s f1, f2",
            &[0xd3, 0x00, 0x01, 0x42],
            IsaFeature::RiscvBase,
        ),
        (
            "fcvt.w.s x1, f2",
            &[0xd3, 0x70, 0x01, 0xc0],
            IsaFeature::RiscvBase,
        ),
        (
            "fmv.x.w x1, f2",
            &[0xd3, 0x00, 0x01, 0xe0],
            IsaFeature::RiscvBase,
        ),
        (
            "fmv.x.d x1, f2",
            &[0xd3, 0x00, 0x01, 0xe2],
            IsaFeature::RiscvBase,
        ),
        ("c.addi x8, 4", &[0x11, 0x04], IsaFeature::RiscvBase),
        ("c.ld x8, 8(x9)", &[0x80, 0x64], IsaFeature::RiscvBase),
        ("c.sd x8, 8(x9)", &[0x80, 0xe4], IsaFeature::RiscvBase),
        ("c.fld f8, 8(x9)", &[0x80, 0x24], IsaFeature::RiscvBase),
        ("c.fsd f8, 8(x9)", &[0x80, 0xa4], IsaFeature::RiscvBase),
        ("c.sub x8, x9", &[0x05, 0x8c], IsaFeature::RiscvBase),
        ("c.xor x8, x9", &[0x25, 0x8c], IsaFeature::RiscvBase),
        ("c.or x8, x9", &[0x45, 0x8c], IsaFeature::RiscvBase),
        ("c.and x8, x9", &[0x65, 0x8c], IsaFeature::RiscvBase),
        ("c.subw x8, x9", &[0x05, 0x9c], IsaFeature::RiscvBase),
        ("c.addw x8, x9", &[0x25, 0x9c], IsaFeature::RiscvBase),
        // --- 2. RiscvZba (all 8 instructions, including shamt[5]=1 slli.uw) ---
        (
            "add.uw x1, x2, x3",
            &[0xbb, 0x00, 0x31, 0x08],
            IsaFeature::RiscvZba,
        ),
        (
            "sh1add x1, x2, x3",
            &[0xb3, 0x20, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "sh2add x1, x2, x3",
            &[0xb3, 0x40, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "sh3add x1, x2, x3",
            &[0xb3, 0x60, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "sh1add.uw x1, x2, x3",
            &[0xbb, 0x20, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "sh2add.uw x1, x2, x3",
            &[0xbb, 0x40, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "sh3add.uw x1, x2, x3",
            &[0xbb, 0x60, 0x31, 0x20],
            IsaFeature::RiscvZba,
        ),
        (
            "slli.uw x1, x2, 5",
            &[0x9b, 0x10, 0x51, 0x08],
            IsaFeature::RiscvZba,
        ),
        (
            "slli.uw x1, x2, 33",
            &[0x9b, 0x10, 0x11, 0x0a],
            IsaFeature::RiscvZba,
        ),
        // --- 3. RiscvZbb (all 24 RV64 instructions, including shamt[5]=1 rori) ---
        (
            "andn x1, x2, x3",
            &[0xb3, 0x70, 0x31, 0x40],
            IsaFeature::RiscvZbb,
        ),
        (
            "orn x1, x2, x3",
            &[0xb3, 0x60, 0x31, 0x40],
            IsaFeature::RiscvZbb,
        ),
        (
            "xnor x1, x2, x3",
            &[0xb3, 0x40, 0x31, 0x40],
            IsaFeature::RiscvZbb,
        ),
        (
            "clz x1, x2",
            &[0x93, 0x10, 0x01, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "clzw x1, x2",
            &[0x9b, 0x10, 0x01, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "ctz x1, x2",
            &[0x93, 0x10, 0x11, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "ctzw x1, x2",
            &[0x9b, 0x10, 0x11, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "cpop x1, x2",
            &[0x93, 0x10, 0x21, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "cpopw x1, x2",
            &[0x9b, 0x10, 0x21, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "max x1, x2, x3",
            &[0xb3, 0x60, 0x31, 0x0a],
            IsaFeature::RiscvZbb,
        ),
        (
            "maxu x1, x2, x3",
            &[0xb3, 0x70, 0x31, 0x0a],
            IsaFeature::RiscvZbb,
        ),
        (
            "min x1, x2, x3",
            &[0xb3, 0x40, 0x31, 0x0a],
            IsaFeature::RiscvZbb,
        ),
        (
            "minu x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x0a],
            IsaFeature::RiscvZbb,
        ),
        (
            "sext.b x1, x2",
            &[0x93, 0x10, 0x41, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "sext.h x1, x2",
            &[0x93, 0x10, 0x51, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "zext.h x1, x2",
            &[0xbb, 0x40, 0x01, 0x08],
            IsaFeature::RiscvZbb,
        ),
        (
            "rol x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "rolw x1, x2, x3",
            &[0xbb, 0x10, 0x31, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "ror x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "rorw x1, x2, x3",
            &[0xbb, 0x50, 0x31, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "rori x1, x2, 5",
            &[0x93, 0x50, 0x51, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "rori x1, x2, 33",
            &[0x93, 0x50, 0x11, 0x62],
            IsaFeature::RiscvZbb,
        ),
        (
            "roriw x1, x2, 5",
            &[0x9b, 0x50, 0x51, 0x60],
            IsaFeature::RiscvZbb,
        ),
        (
            "orc.b x1, x2",
            &[0x93, 0x50, 0x71, 0x28],
            IsaFeature::RiscvZbb,
        ),
        (
            "rev8 x1, x2",
            &[0x93, 0x50, 0x81, 0x6b],
            IsaFeature::RiscvZbb,
        ),
        // --- 4. RiscvZbc (all 3 carry-less multiply instructions) ---
        (
            "clmul x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x0a],
            IsaFeature::RiscvZbc,
        ),
        (
            "clmulh x1, x2, x3",
            &[0xb3, 0x30, 0x31, 0x0a],
            IsaFeature::RiscvZbc,
        ),
        (
            "clmulr x1, x2, x3",
            &[0xb3, 0x20, 0x31, 0x0a],
            IsaFeature::RiscvZbc,
        ),
        // --- 5. RiscvZbs (all 8 instructions, testing shamt[5]=0 and shamt[5]=1) ---
        (
            "bclr x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x48],
            IsaFeature::RiscvZbs,
        ),
        (
            "bclri x1, x2, 5",
            &[0x93, 0x10, 0x51, 0x48],
            IsaFeature::RiscvZbs,
        ),
        (
            "bclri x1, x2, 37",
            &[0x93, 0x10, 0x51, 0x4a],
            IsaFeature::RiscvZbs,
        ),
        (
            "bext x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x48],
            IsaFeature::RiscvZbs,
        ),
        (
            "bexti x1, x2, 5",
            &[0x93, 0x50, 0x51, 0x48],
            IsaFeature::RiscvZbs,
        ),
        (
            "bexti x1, x2, 37",
            &[0x93, 0x50, 0x51, 0x4a],
            IsaFeature::RiscvZbs,
        ),
        (
            "binv x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x68],
            IsaFeature::RiscvZbs,
        ),
        (
            "binvi x1, x2, 5",
            &[0x93, 0x10, 0x51, 0x68],
            IsaFeature::RiscvZbs,
        ),
        (
            "binvi x1, x2, 37",
            &[0x93, 0x10, 0x51, 0x6a],
            IsaFeature::RiscvZbs,
        ),
        (
            "bset x1, x2, x3",
            &[0xb3, 0x10, 0x31, 0x28],
            IsaFeature::RiscvZbs,
        ),
        (
            "bseti x1, x2, 5",
            &[0x93, 0x10, 0x51, 0x28],
            IsaFeature::RiscvZbs,
        ),
        (
            "bseti x1, x2, 37",
            &[0x93, 0x10, 0x51, 0x2a],
            IsaFeature::RiscvZbs,
        ),
        // --- 6. RiscvZfh (Zfh / Zfhmin loads, stores, FMA, ALU, converts, moves) ---
        (
            "flh f1, 0(x2)",
            &[0x87, 0x10, 0x01, 0x00],
            IsaFeature::RiscvZfh,
        ),
        (
            "fsh f1, 0(x2)",
            &[0x27, 0x10, 0x11, 0x00],
            IsaFeature::RiscvZfh,
        ),
        (
            "fadd.h f1, f2, f3",
            &[0xd3, 0x70, 0x31, 0x04],
            IsaFeature::RiscvZfh,
        ),
        (
            "fmul.h f1, f2, f3",
            &[0xd3, 0x70, 0x31, 0x14],
            IsaFeature::RiscvZfh,
        ),
        (
            "fmadd.h f1, f2, f3, f4",
            &[0xc3, 0x70, 0x31, 0x24],
            IsaFeature::RiscvZfh,
        ),
        (
            "fmsub.h f1, f2, f3, f4",
            &[0xc7, 0x70, 0x31, 0x24],
            IsaFeature::RiscvZfh,
        ),
        (
            "fnmsub.h f1, f2, f3, f4",
            &[0xcb, 0x70, 0x31, 0x24],
            IsaFeature::RiscvZfh,
        ),
        (
            "fnmadd.h f1, f2, f3, f4",
            &[0xcf, 0x70, 0x31, 0x24],
            IsaFeature::RiscvZfh,
        ),
        (
            "fcvt.h.s f1, f2",
            &[0xd3, 0x70, 0x01, 0x44],
            IsaFeature::RiscvZfh,
        ),
        (
            "fcvt.h.d f1, f2",
            &[0xd3, 0x70, 0x11, 0x44],
            IsaFeature::RiscvZfh,
        ),
        (
            "fcvt.s.h f1, f2",
            &[0xd3, 0x00, 0x21, 0x40],
            IsaFeature::RiscvZfh,
        ),
        (
            "fcvt.d.h f1, f2",
            &[0xd3, 0x00, 0x21, 0x42],
            IsaFeature::RiscvZfh,
        ),
        (
            "fmv.x.h x1, f2",
            &[0xd3, 0x00, 0x01, 0xe4],
            IsaFeature::RiscvZfh,
        ),
        (
            "fmv.h.x f1, x2",
            &[0xd3, 0x00, 0x01, 0xf4],
            IsaFeature::RiscvZfh,
        ),
        // --- 7. RiscvV (RVV 1.0: OP-V config/ALU + vector loads/stores across widths) ---
        (
            "vsetvli x1, x2, e32, m1, ta, ma",
            &[0xd7, 0x70, 0x01, 0x0d],
            IsaFeature::RiscvV,
        ),
        (
            "vsetivli x1, 4, e64, m2, ta, ma",
            &[0xd7, 0x70, 0x92, 0xcd],
            IsaFeature::RiscvV,
        ),
        (
            "vsetvl x1, x2, x3",
            &[0xd7, 0x70, 0x31, 0x80],
            IsaFeature::RiscvV,
        ),
        (
            "vadd.vv v1, v2, v3",
            &[0xd7, 0x80, 0x21, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vfmacc.vv v1, v2, v3",
            &[0xd7, 0x10, 0x31, 0xb2],
            IsaFeature::RiscvV,
        ),
        (
            "vle8.v v1, (x2)",
            &[0x87, 0x00, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vle16.v v1, (x2)",
            &[0x87, 0x50, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vle32.v v1, (x2)",
            &[0x87, 0x60, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vle64.v v1, (x2)",
            &[0x87, 0x70, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vse8.v v1, (x2)",
            &[0xa7, 0x00, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vse16.v v1, (x2)",
            &[0xa7, 0x50, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vse32.v v1, (x2)",
            &[0xa7, 0x60, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        (
            "vse64.v v1, (x2)",
            &[0xa7, 0x70, 0x01, 0x02],
            IsaFeature::RiscvV,
        ),
        // --- 8. RiscvZknd (all 3 RV64 scalar AES decryption instructions) ---
        (
            "aes64ds x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x3a],
            IsaFeature::RiscvZknd,
        ),
        (
            "aes64dsm x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x3e],
            IsaFeature::RiscvZknd,
        ),
        (
            "aes64im x1, x2",
            &[0x93, 0x10, 0x01, 0x30],
            IsaFeature::RiscvZknd,
        ),
        // --- 9. RiscvZkne (all 4 RV64 scalar AES encryption/keysched instructions) ---
        (
            "aes64es x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x32],
            IsaFeature::RiscvZkne,
        ),
        (
            "aes64esm x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x36],
            IsaFeature::RiscvZkne,
        ),
        (
            "aes64ks1i x1, x2, 3",
            &[0x93, 0x10, 0x31, 0x31],
            IsaFeature::RiscvZkne,
        ),
        (
            "aes64ks2 x1, x2, x3",
            &[0xb3, 0x00, 0x31, 0x7e],
            IsaFeature::RiscvZkne,
        ),
        // --- 10. RiscvZknh (all 8 RV64 SHA-256 / SHA-512 instructions) ---
        (
            "sha256sig0 x1, x2",
            &[0x93, 0x10, 0x21, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha256sig1 x1, x2",
            &[0x93, 0x10, 0x31, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha256sum0 x1, x2",
            &[0x93, 0x10, 0x01, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha256sum1 x1, x2",
            &[0x93, 0x10, 0x11, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha512sig0 x1, x2",
            &[0x93, 0x10, 0x61, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha512sig1 x1, x2",
            &[0x93, 0x10, 0x71, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha512sum0 x1, x2",
            &[0x93, 0x10, 0x41, 0x10],
            IsaFeature::RiscvZknh,
        ),
        (
            "sha512sum1 x1, x2",
            &[0x93, 0x10, 0x51, 0x10],
            IsaFeature::RiscvZknh,
        ),
        // --- 11. RiscvZicond (all 2 conditional-zero instructions) ---
        (
            "czero.eqz x1, x2, x3",
            &[0xb3, 0x50, 0x31, 0x0e],
            IsaFeature::RiscvZicond,
        ),
        (
            "czero.nez x1, x2, x3",
            &[0xb3, 0x70, 0x31, 0x0e],
            IsaFeature::RiscvZicond,
        ),
        // --- 12. RiscvZcb (all 12 RV64 16-bit compressed instructions) ---
        ("c.lbu x8, 0(x9)", &[0x80, 0x80], IsaFeature::RiscvZcb),
        ("c.lhu x8, 0(x9)", &[0x80, 0x84], IsaFeature::RiscvZcb),
        ("c.lh x8, 0(x9)", &[0xc0, 0x84], IsaFeature::RiscvZcb),
        ("c.sb x8, 0(x9)", &[0x80, 0x88], IsaFeature::RiscvZcb),
        ("c.sh x8, 0(x9)", &[0x80, 0x8c], IsaFeature::RiscvZcb),
        ("c.zext.b x8", &[0x61, 0x9c], IsaFeature::RiscvZcb),
        ("c.sext.b x8", &[0x65, 0x9c], IsaFeature::RiscvZcb),
        ("c.zext.h x8", &[0x69, 0x9c], IsaFeature::RiscvZcb),
        ("c.sext.h x8", &[0x6d, 0x9c], IsaFeature::RiscvZcb),
        ("c.zext.w x8", &[0x71, 0x9c], IsaFeature::RiscvZcb),
        ("c.not x8", &[0x75, 0x9c], IsaFeature::RiscvZcb),
        ("c.mul x8, x9", &[0x45, 0x9c], IsaFeature::RiscvZcb),
    ];

    let mut seen = BTreeSet::new();
    for &(name, raw, expected) in cases {
        let insn = decode_one_riscv64(raw);
        assert_eq!(
            insn.len as usize,
            raw.len(),
            "{name}: expected len {}, got {}",
            raw.len(),
            insn.len
        );
        assert!(!insn.invalid, "{name}: unexpectedly marked invalid");
        assert_eq!(
            insn.feature, expected,
            "{name} ({raw:02X?}): expected {:?}, got {:?} (mnemonic={})",
            expected, insn.feature, insn.mnemonic
        );
        seen.insert(insn.feature);
    }

    let all_rv: BTreeSet<IsaFeature> = IsaFeature::ALL
        .iter()
        .copied()
        .filter(|f| f.arch() == TargetArch::RiscV64)
        .collect();
    assert_eq!(all_rv.len(), 12);
    assert_eq!(
        seen, all_rv,
        "all 12 RISC-V 64 feature classes must be verified"
    );
}

#[test]
fn decodes_mixed_16bit_and_32bit_stream_48bit_64bit_and_short_tails() {
    // Mixed 16-bit + 32-bit stream where 32-bit instructions begin on 2-byte unaligned offsets:
    //   0: c.addi x8, 4 (2B, Base)
    //   2: sh2add x1, x2, x3 (4B, Zba)
    //   6: c.mul x8, x9 (2B, Zcb)
    //   8: czero.eqz x1, x2, x3 (4B, Zicond)
    //  12: vsetvli x1, x2, e32, m1, ta, ma (4B, V)
    //  16: c.subw x8, x9 (2B, Base)
    //  18: c.jr ra (2B, Base)
    let mut stream = Vec::new();
    stream.extend_from_slice(&[0x11, 0x04]);
    stream.extend_from_slice(&[0xb3, 0x40, 0x31, 0x20]);
    stream.extend_from_slice(&[0x45, 0x9c]);
    stream.extend_from_slice(&[0xb3, 0x50, 0x31, 0x0e]);
    stream.extend_from_slice(&[0xd7, 0x70, 0x01, 0x0d]);
    stream.extend_from_slice(&[0x05, 0x9c]);
    stream.extend_from_slice(&[0x82, 0x80]);

    let expected = [
        (0usize, 2u8, IsaFeature::RiscvBase),
        (2, 4, IsaFeature::RiscvZba),
        (6, 2, IsaFeature::RiscvZcb),
        (8, 4, IsaFeature::RiscvZicond),
        (12, 4, IsaFeature::RiscvV),
        (16, 2, IsaFeature::RiscvBase),
        (18, 2, IsaFeature::RiscvBase),
    ];

    let mut pos = 0usize;
    let mut got = Vec::new();
    while pos < stream.len() {
        let d = decode_one_riscv64(&stream[pos..]);
        assert!(!d.invalid);
        got.push((pos, d.len, d.feature));
        pos += d.len as usize;
    }
    assert_eq!(pos, stream.len());
    assert_eq!(got, expected);

    // 48-bit (bits[5:0]==0x1F) and 64-bit (bits[6:0]==0x3F) encodings
    let d48 = decode_one_riscv64(&[0x1F, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(d48.len, 6);
    assert!(!d48.invalid);
    assert_eq!(d48.feature, IsaFeature::RiscvBase);

    let d64 = decode_one_riscv64(&[0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(d64.len, 8);
    assert!(!d64.invalid);
    assert_eq!(d64.feature, IsaFeature::RiscvBase);

    // 0x7F reserved >= 80-bit / 0xFFFF data steps by 2 bytes with invalid=true
    let d7f = decode_one_riscv64(&[0x7F, 0xFF, 0xFF, 0xFF]);
    assert_eq!(d7f.len, 2);
    assert!(d7f.invalid);
    assert_eq!(d7f.feature, IsaFeature::RiscvBase);

    // Truncated tails never panic
    for tail in [
        &[][..],
        &[0x13],
        &[0x13, 0x00, 0x00],
        &[0x1F, 0x00, 0x00, 0x00, 0x00],
        &[0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ] {
        let d = decode_one_riscv64(tail);
        assert_eq!(d.len as usize, tail.len());
        assert!(d.invalid);
        assert_eq!(d.feature, IsaFeature::RiscvBase);
    }
}

fn build_elf64_with_symbols(e_machine: u16, text: &[u8], symbols: &[(&str, u64, u64)]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut buf = vec![0u8; 64]; // ELF64 Ehdr placeholder

    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut name_offsets = Vec::new();
    for (name, _, _) in symbols {
        name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (idx, (_, off, size)) in symbols.iter().enumerate() {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_offsets[idx].to_le_bytes());
        sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // .text
        sym[8..16].copy_from_slice(&(text_vaddr + *off).to_le_bytes());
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

    // Fill ELF64 Ehdr
    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[test]
fn cli_riscv64_elf64_scan_check_diff_explain_formats_and_mixed_3arch_walk() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_riscv64_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create riscv64 cli temp dir");

    // 1. Pure RV64GC baseline binary (mixed 16-bit + 32-bit, zero false positives)
    let mut base_code = Vec::new();
    base_code.extend_from_slice(&[0x11, 0x04]); // c.addi x8, 4
    base_code.extend_from_slice(&[0xb3, 0x00, 0x31, 0x00]); // add x1, x2, x3
    base_code.extend_from_slice(&[0xb3, 0x00, 0x31, 0x02]); // mul x1, x2, x3
    base_code.extend_from_slice(&[0x87, 0xb0, 0x81, 0x00]); // fld f1, 8(x3)
    base_code.extend_from_slice(&[0xd3, 0x70, 0x31, 0x02]); // fadd.d f1, f2, f3
    base_code.extend_from_slice(&[0x05, 0x9c]); // c.subw x8, x9
    base_code.extend_from_slice(&[0x25, 0x9c]); // c.addw x8, x9
    base_code.extend_from_slice(&[0x82, 0x80]); // ret
    let rv_base_path = dir.join("rv64gc_base.elf");
    fs::write(
        &rv_base_path,
        build_elf64_with_symbols(243, &base_code, &[("base_fn", 0, base_code.len() as u64)]),
    )
    .unwrap();

    // 2. RVA22U64 binary: hash_fn (Zba + Zbb + Zbs) + fp16_fn (Zfh)
    let mut rva22_code = Vec::new();
    rva22_code.extend_from_slice(&[0xb3, 0x40, 0x31, 0x20]); // sh2add (Zba)
    rva22_code.extend_from_slice(&[0x93, 0x50, 0x81, 0x6b]); // rev8 (Zbb)
    rva22_code.extend_from_slice(&[0x93, 0x10, 0x51, 0x28]); // bseti (Zbs)
    rva22_code.extend_from_slice(&[0x82, 0x80]); // ret (len=14)
    let fp16_off = rva22_code.len() as u64;
    rva22_code.extend_from_slice(&[0x87, 0x10, 0x01, 0x00]); // flh (Zfh)
    rva22_code.extend_from_slice(&[0xd3, 0x00, 0x21, 0x40]); // fcvt.s.h (Zfh)
    rva22_code.extend_from_slice(&[0x82, 0x80]); // ret (len=10)
    let rv_rva22_path = dir.join("rva22_app.elf");
    fs::write(
        &rv_rva22_path,
        build_elf64_with_symbols(
            243,
            &rva22_code,
            &[("hash_fn", 0, fp16_off), ("fp16_fn", fp16_off, 10)],
        ),
    )
    .unwrap();

    // 3. RVA23U64 + Crypto binary: vec_kernel (V + Zicond + Zcb) + crypto_fn (Zkne + Zknh)
    let mut rva23_code = Vec::new();
    rva23_code.extend_from_slice(&[0xd7, 0x70, 0x01, 0x0d]); // vsetvli (V)
    rva23_code.extend_from_slice(&[0x87, 0x60, 0x01, 0x02]); // vle32.v (V)
    rva23_code.extend_from_slice(&[0xd7, 0x80, 0x21, 0x02]); // vadd.vv (V)
    rva23_code.extend_from_slice(&[0xb3, 0x50, 0x31, 0x0e]); // czero.eqz (Zicond)
    rva23_code.extend_from_slice(&[0x45, 0x9c]); // c.mul (Zcb)
    rva23_code.extend_from_slice(&[0x61, 0x9c]); // c.zext.b (Zcb)
    rva23_code.extend_from_slice(&[0x82, 0x80]); // ret (len=22)
    let crypto_off = rva23_code.len() as u64;
    rva23_code.extend_from_slice(&[0xb3, 0x00, 0x31, 0x32]); // aes64es (Zkne)
    rva23_code.extend_from_slice(&[0x93, 0x10, 0x01, 0x10]); // sha256sum0 (Zknh)
    rva23_code.extend_from_slice(&[0x82, 0x80]); // ret (len=10)
    let rv_rva23_path = dir.join("rva23_crypto.elf");
    fs::write(
        &rv_rva23_path,
        build_elf64_with_symbols(
            243,
            &rva23_code,
            &[("vec_kernel", 0, crypto_off), ("crypto_fn", crypto_off, 10)],
        ),
    )
    .unwrap();

    // Baseline binary: zero false positives, passes rv64gc and rva20u64
    let base_scan = Command::new(bin)
        .args(["scan", rv_base_path.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("scan rv64gc_base");
    assert_eq!(base_scan.status.code(), Some(0));
    let bs = String::from_utf8_lossy(&base_scan.stdout);
    assert!(bs.contains("\"arch\": \"riscv64\""));
    assert!(bs.contains("\"min_profile\": \"rv64gc\""));
    assert!(bs.contains("\"rv64-base\""));
    assert!(!bs.contains("\"rv-zba\""));
    assert!(!bs.contains("\"rv-v\""));
    assert!(!bs.contains("\"rv-zcb\""));

    for target in ["rv64gc", "rva20u64"] {
        let chk = Command::new(bin)
            .args(["check", rv_base_path.to_str().unwrap(), "--target", target])
            .output()
            .expect("check baseline");
        assert_eq!(
            chk.status.code(),
            Some(0),
            "baseline binary must pass {target}: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    // Scan RVA22 binary across all 6 formats with --by-symbol
    for fmt in ["text", "json", "sarif", "markdown", "github", "html"] {
        let out = Command::new(bin)
            .args([
                "scan",
                rv_rva22_path.to_str().unwrap(),
                "--by-symbol",
                "--format",
                fmt,
            ])
            .output()
            .expect("scan rva22 format");
        assert_eq!(out.status.code(), Some(0), "scan --format {fmt} failed");
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("riscv64") || fmt == "sarif" || fmt == "github",
            "format {fmt} output unexpected: {s}"
        );
    }

    // Check RVA22 against rv64gc (fail), rva22u64 via --target and --profile (pass), and scoped --allow-symbol (pass)
    let fail_gc = Command::new(bin)
        .args([
            "check",
            rv_rva22_path.to_str().unwrap(),
            "--target",
            "rv64gc",
            "--format",
            "json",
        ])
        .output()
        .expect("check rva22 against rv64gc");
    assert_eq!(fail_gc.status.code(), Some(1));
    let fgc = String::from_utf8_lossy(&fail_gc.stdout);
    assert!(fgc.contains("\"min_profile\": \"rva22u64\""));
    assert!(fgc.contains("\"hash_fn\""));
    assert!(fgc.contains("\"fp16_fn\""));

    let pass_rva22 = Command::new(bin)
        .args([
            "check",
            rv_rva22_path.to_str().unwrap(),
            "--profile",
            "rva22u64",
        ])
        .output()
        .expect("check rva22 with --profile");
    assert_eq!(pass_rva22.status.code(), Some(0));

    let pass_allow_sym = Command::new(bin)
        .args([
            "check",
            rv_rva22_path.to_str().unwrap(),
            "--target",
            "rv64gc",
            "--allow-symbol",
            "hash_fn=rv-b",
            "--allow-symbol",
            "fp16_fn=zfh",
        ])
        .output()
        .expect("check rva22 with --allow-symbol");
    assert_eq!(
        pass_allow_sym.status.code(),
        Some(0),
        "scoped --allow-symbol failed: {}",
        String::from_utf8_lossy(&pass_allow_sym.stdout)
    );

    // Check pure RVA23 binary has min_profile == "rva23u64" and passes --target rva23u64
    let rv_rva23_pure_path = dir.join("rva23_pure.elf");
    fs::write(
        &rv_rva23_pure_path,
        build_elf64_with_symbols(
            243,
            &rva23_code[..crypto_off as usize],
            &[("vec_kernel", 0, crypto_off)],
        ),
    )
    .unwrap();
    let pure_rva23 = Command::new(bin)
        .args([
            "check",
            rv_rva23_pure_path.to_str().unwrap(),
            "--target",
            "rva23u64",
            "--format",
            "json",
        ])
        .output()
        .expect("check pure rva23");
    assert_eq!(pure_rva23.status.code(), Some(0));
    let pr23 = String::from_utf8_lossy(&pure_rva23.stdout);
    assert!(pr23.contains("\"min_profile\": \"rva23u64\""));

    // Check RVA23+crypto against rva23u64 (fails on crypto_fn only), passes with --allow rv-zkn
    let fail_rva23 = Command::new(bin)
        .args([
            "check",
            rv_rva23_path.to_str().unwrap(),
            "--target",
            "rva23u64",
            "--format",
            "json",
        ])
        .output()
        .expect("check rva23_crypto against rva23u64");
    assert_eq!(fail_rva23.status.code(), Some(1));
    let fr23 = String::from_utf8_lossy(&fail_rva23.stdout);
    assert!(fr23.contains("\"min_profile\": \"custom\""));
    assert!(fr23.contains("\"crypto_fn\""));
    assert!(fr23.contains("\"rv-zkne\""));
    assert!(fr23.contains("\"rv-zknh\""));

    let pass_rva23_zkn = Command::new(bin)
        .args([
            "check",
            rv_rva23_path.to_str().unwrap(),
            "--target",
            "rva23u64",
            "--allow",
            "rv-zkn",
        ])
        .output()
        .expect("check rva23_crypto with --allow rv-zkn");
    assert_eq!(pass_rva23_zkn.status.code(), Some(0));

    // Cross-architecture mismatch guards -> exit 2
    for args in [
        vec![
            "check",
            rv_base_path.to_str().unwrap(),
            "--target",
            "x86-64-v3",
        ],
        vec![
            "check",
            rv_base_path.to_str().unwrap(),
            "--target",
            "neoverse-v1",
        ],
        vec!["check", rv_base_path.to_str().unwrap(), "--forbid", "avx2"],
        vec!["scan", rv_base_path.to_str().unwrap(), "--arch", "x86-64"],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("arch mismatch");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}",
            out.status.code()
        );
    }

    // Diff with --by-symbol, --fail-on-regression, --ignore, and JSON baseline snapshot
    let diff_fail = Command::new(bin)
        .args([
            "diff",
            rv_base_path.to_str().unwrap(),
            rv_rva22_path.to_str().unwrap(),
            "--by-symbol",
            "--fail-on-regression",
            "--format",
            "json",
        ])
        .output()
        .expect("diff rv64gc vs rva22");
    assert_eq!(diff_fail.status.code(), Some(1));
    let df = String::from_utf8_lossy(&diff_fail.stdout);
    assert!(df.contains("\"arch\": \"riscv64\""));
    assert!(df.contains("\"rv-zba\""));
    assert!(df.contains("\"rv-zfh\""));
    assert!(df.contains("\"hash_fn\""));

    let diff_ignored = Command::new(bin)
        .args([
            "diff",
            rv_base_path.to_str().unwrap(),
            rv_rva22_path.to_str().unwrap(),
            "--ignore",
            "rv-b,zfh",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff with --ignore rv-b,zfh");
    assert_eq!(diff_ignored.status.code(), Some(0));

    let snap_path = dir.join("rv_base_snapshot.json");
    let snap_gen = Command::new(bin)
        .args([
            "scan",
            rv_base_path.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
            "--out",
            snap_path.to_str().unwrap(),
        ])
        .output()
        .expect("write rv baseline snapshot");
    assert_eq!(snap_gen.status.code(), Some(0));
    let snap_diff = Command::new(bin)
        .args([
            "diff",
            snap_path.to_str().unwrap(),
            rv_rva22_path.to_str().unwrap(),
            "--format",
            "html",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff snapshot vs rva22 html");
    assert_eq!(snap_diff.status.code(), Some(1));
    let sd_html = String::from_utf8_lossy(&snap_diff.stdout);
    assert!(sd_html.contains("<!DOCTYPE html>"));
    assert!(sd_html.contains("riscv64"));

    // Explain and profiles subcommands
    let exp_prof = Command::new(bin)
        .args(["explain", "rva23u64"])
        .output()
        .expect("explain rva23u64");
    assert_eq!(exp_prof.status.code(), Some(0));
    let ep = String::from_utf8_lossy(&exp_prof.stdout);
    assert!(ep.contains("Target Profile: rva23u64"));
    assert!(ep.contains("riscv64"));
    assert!(ep.contains("rv-v"));

    let exp_feat = Command::new(bin)
        .args(["explain", "rv-zbb", "--format", "json"])
        .output()
        .expect("explain rv-zbb json");
    assert_eq!(exp_feat.status.code(), Some(0));
    let ef = String::from_utf8_lossy(&exp_feat.stdout);
    assert!(ef.contains("\"id\": \"rv-zbb\""));
    assert!(ef.contains("\"arch\": \"riscv64\""));
    assert!(ef.contains("\"min_profile\": \"rva22u64\""));

    let profs = Command::new(bin)
        .args(["profiles", "--format", "markdown"])
        .output()
        .expect("profiles markdown");
    assert_eq!(profs.status.code(), Some(0));
    let pm = String::from_utf8_lossy(&profs.stdout);
    assert!(pm.contains("rv64gc"));
    assert!(pm.contains("rva20u64"));
    assert!(pm.contains("rva22u64"));
    assert!(pm.contains("rva23u64"));

    // Recursive walk over a mixed 3-architecture directory (x86-64 + AArch64 + RISC-V 64)
    let mix_dir = dir.join("mixed_3arch");
    fs::create_dir_all(&mix_dir).unwrap();
    fs::write(
        mix_dir.join("x86_app.elf"),
        build_elf64_with_symbols(62, &[0x90, 0xC3], &[("x86_fn", 0, 2)]),
    )
    .unwrap();
    fs::write(
        mix_dir.join("arm_app.elf"),
        build_elf64_with_symbols(
            183,
            &[0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6],
            &[("arm_fn", 0, 8)],
        ),
    )
    .unwrap();
    fs::write(
        mix_dir.join("rv_app.elf"),
        build_elf64_with_symbols(243, &rva22_code, &[("hash_fn", 0, fp16_off)]),
    )
    .unwrap();

    let mix_scan = Command::new(bin)
        .args(["scan", "-r", mix_dir.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("scan mixed 3arch dir");
    assert_eq!(mix_scan.status.code(), Some(0));
    let ms = String::from_utf8_lossy(&mix_scan.stdout);
    assert!(ms.contains("\"arch\": \"x86-64\""));
    assert!(ms.contains("\"arch\": \"aarch64\""));
    assert!(ms.contains("\"arch\": \"riscv64\""));

    let _ = fs::remove_dir_all(&dir);
}
