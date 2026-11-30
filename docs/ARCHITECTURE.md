# `isa-audit` Architecture

## Pipeline Overview

```
Files / Archives / Directories
        |
        v
+---------------------+
|    src/walk.rs      |  Non-symlink-following sorted directory walk and
|  Target Discovery   |  20-byte header sniff (ELF64 x86-64, !<arch>, !<thin>)
+----------+----------+
           |  Vec<PathBuf> + skipped_non_elf
           v
+---------------------+
|   src/archive.rs    |  GNU and BSD .a archive parser plus GNU thin archive
|   Archive Reader    |  resolver with canonicalized path and file-type guards
+----------+----------+
           |  ELF64 bytes per binary or member
           v
+---------------------+
|     src/elf.rs      |  Bounds-checked ELF64 parser: extended section counts,
|    ELF64 Parser     |  SHF_EXECINSTR / PT_LOAD fallback, STT_FUNC & IFUNC map
+----------+----------+
           |  Vec<ExecSection> + Vec<SymbolSpan>
           v
+---------------------+
|   src/analyzer.rs   |  Function-boundary resynchronization, stack-array counts,
|   Section Scanner   |  u64 forbidden bitmask, 1-entry cached symbol attribution
+----------+----------+
           |  decode_one(&[u8]) -> DecodedInsn
           v
+---------------------+
|   src/decoder.rs    |  64-bit x86-64 length and ISA feature decoder (36 features):
|   x86-64 Decoder    |  Legacy prefixes -> REX / VEX2 / VEX3 / EVEX ->
+----------+----------+  Opcode maps (1B, 0F, 0F38, 0F3A, EVEX map 5/6) -> ModRM/Imm
           |
           v
+---------------------+
|    src/report.rs    |  Deterministic single-file, diff, batch, bench, and
|    Report Engine    |  profile renderers: text, RFC 8259 JSON, SARIF 2.1.0,
+---------------------+  GFM Markdown, and GitHub Actions annotations
```

Supporting modules:
- `src/isa.rs` defines the 36 `IsaFeature` variants (with bijective `0..COUNT` indices fitting in a `u64` bitmask), group aliases (`avx512`, `avx512-v4`, `bmi`), the 8 `TargetProfile` levels, and `infer_min_profile`.
- `src/completions.rs` generates Bash, Zsh, and Fish completion scripts dynamically from `TargetProfile::ALL` and `IsaFeature::ALL`.
- `src/main.rs` splits CLI handling into pure `parse_args(&[String]) -> Result<Command, String>` and `exec(Command) -> Result<ExitCode, String>`.

## Key Engineering Decisions

### 1. Function-Boundary Resynchronization and Stripped Fallback
Linear disassembly over an entire `.text` section can desynchronize if inline jump tables or padding sit between functions. When `.symtab` or `.dynsym` is present, `analyzer.rs` partitions executable ranges along sorted `STT_FUNC` and `STT_GNU_IFUNC` spans `[addr, addr + size)` and restarts the decoder at every function entry point. Section-header-stripped binaries (`e_shoff == 0`) fall back to executable `PT_LOAD` segments (`PF_X`) with linear sweep and 1-byte recovery on invalid encodings.

### 2. Zero-Allocation Hot Loop
The inner x86-64 decoder (`decoder::decode_one`) operates purely on `&[u8]` slices with stack-only `Copy` structs (`DecodedInsn`). In `analyzer::scan_section`, per-instruction feature counting writes into a stack `[u64; IsaFeature::COUNT]` array and policy checks test a precomputed `u64` bitmask (`(forbidden_mask & (1u64 << feat_idx)) != 0`), folding nonzero counts into `BTreeMap` once per section. In `--by-symbol` mode, counts accumulate in `BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]>` keyed by symbol index using a single-entry cached address span from `ElfBinary::resolve_symbol_cached`, skipping redundant binary searches and heap string allocations while staying identical to direct symbol lookup across overlapping spans and gaps.

### 3. Strict 64-Bit Encoding Rules
- In 64-bit mode, `0xC4` (VEX3), `0xC5` (VEX2), and `0x62` (EVEX) are never valid legacy `LES`/`LDS`/`BOUND` opcodes, but padding bytes in data islands can match those byte values. The decoder validates map bits (`mmmmm` in `1..=3` for VEX, `P1.bit2 == 1`, `P0.bit3 == 0`, and map in `1..=3 | 5 | 6` for EVEX) and rejects malformed sequences instead of misreporting false AVX or AVX-512 hits.
- `vzeroupper`/`vzeroall` (`VEX.0F 0x77`) take no ModRM byte; handling this explicitly avoids consuming the first byte of the following instruction.
- VEX-encoded AVX-512 opmask instructions (`kmov*`, `kand*`, `kadd*`, `kunpck*`, `ktest*`, `kshift*`) are classified as `Avx512F`, `Avx512Bw`, or `Avx512Dq` before falling through to plain `Avx`.
- Post-v4 EVEX instructions (`AVX-512FP16`, `AVX-512VNNI`, `AVX-512VBMI`, `AVX-512BITALG`, `AVX-512VPOPCNTDQ`, `AVX-512IFMA`, `AVX-512BF16`, `GFNI`, `VAES`, `VPCLMULQDQ`) are classified before the `Avx512Vl` and `Avx512F` fallbacks so 128-bit and 256-bit post-Skylake-X encodings fail `x86-64-v4` checks.
- `REX.W` widens `0xB8..=0xBF` immediates to `imm64` (instead of `imm32`), and `0x66` narrows them to `imm16` when `REX.W == 0`.
- `0xF6`/`0xF7` Group 3 opcodes only carry an immediate operand when `ModRM.reg` is `0` or `1` (`TEST`), not for `NOT`/`NEG`/`MUL`/`DIV`.

### 4. Safe Directory and Thin-Archive Handling
`walk.rs` uses `fs::symlink_metadata` inside directories and never descends into symlinked directories or follows file symlinks, preventing symlink cycle hangs and duplicate scans. `archive.rs` canonicalizes the thin archive base directory once, rejects path-traversal and drive-letter member paths, and verifies that each resolved member target is a regular file (`meta.is_file()`) before reading it.

### 5. Inferred Microarchitecture Level
After scanning all executable sections, `isa.rs` computes the lowest built-in profile (`x86-64-v1`, `x86-64-v2`, `avx-no-fma`, `x86-64-v3`, `x86-64-v4`, `icelake`, `zen4`, or `sapphirerapids`) that supports every observed feature.
