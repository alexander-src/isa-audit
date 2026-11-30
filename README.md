# isa-audit

Static x86-64 ELF64 instruction auditor written in safe Rust with zero dependencies.

![demo](assets/demo.png)

## Why

A single stray `FMA3`, `AVX2`, or post-Skylake-X `AVX-512` instruction inside a rarely hit error path crashes older x86-64 CPUs with `SIGILL` in production. Running tests only exercises code paths that actually execute.

`isa-audit` scans every executable ELF section (`SHF_EXECINSTR`, with `PT_LOAD` fallback on section-stripped binaries) across ELF64 executables, shared objects, `.o` object files, Unix `ar` (`.a` and GNU thin `!<thin>`) archives, and directory trees (`-r`), resyncs at `STT_FUNC` and `STT_GNU_IFUNC` symbol boundaries, decodes legacy, REX, VEX, and EVEX encodings, and prints the exact file, archive member, virtual address, symbol offset, and raw bytes of any forbidden instruction.

## Usage

Grab a prebuilt binary from [Releases](https://github.com/alexander-src/isa-audit/releases), or build from source (`cargo build --release`, ~1s offline):

```bash
# Inspect ISA extensions in a binary, .a archive, or directory tree
isa-audit scan /path/to/binary --by-symbol
isa-audit scan -r ./build/ --format json

# Fail CI if any instruction exceeds a target profile (with optional --allow exceptions)
isa-audit check ./build/app --target avx-no-fma
isa-audit check ./build/app --target x86-64-v2 --allow aes,pclmulqdq
isa-audit check -r -q ./build/ --target icelake --format github

# Fail CI if a new build introduces ISA extensions absent from the old build
isa-audit diff ./build/before.elf ./build/after.elf --fail-on-regression
isa-audit diff ./build/before.elf ./build/after.elf --format markdown --out summary.md
isa-audit diff ./build/before.elf ./build/after.elf --format sarif --out diff.sarif --fail-on-regression

# Emit GitHub Code Scanning SARIF or benchmark decode throughput as JSON
isa-audit check ./build/app --forbid fma3,avx2,avx512 --format sarif --out isa.sarif
isa-audit bench ./build/app --iterations 50 --section .text --format json

# Inspect built-in profiles or generate shell completions (bash, zsh, fish)
isa-audit profiles --format markdown
isa-audit completions bash --out /etc/bash_completion.d/isa-audit
```

Exit codes: `0` pass, `1` policy violation or regression, `2` CLI, I/O, archive, or malformed ELF error.

## Profiles

| Profile | Aliases | Allowed Extensions |
| :--- | :--- | :--- |
| `x86-64-v1` | `x86-64`, `v1`, `baseline` | Baseline SSE, SSE2 |
| `x86-64-v2` | `v2` | v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT |
| `avx-no-fma` | `avx`, `sandybridge` | v2 + AVX, AES-NI, PCLMULQDQ |
| `x86-64-v3` | `v3` | v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE, AES-NI, PCLMULQDQ |
| `x86-64-v4` | `v4` | v3 + AVX-512F, VL, BW, DQ |
| `icelake` | `icelake-server` | v4 + VAES, VPCLMULQDQ, SHA, RDPID, RDRAND, RDSEED, ADX, GFNI, AVX-512 VNNI/VBMI/BITALG/VPOPCNTDQ/IFMA |
| `zen4` | `genoa` | icelake + AVX-512BF16 |
| `sapphirerapids` | `emeraldrapids` | zen4 + AVX-VNNI, AVX-512FP16 |

`isa-audit` tracks 36 ISA feature variants in total. In `--allow` and `--forbid`, `avx512` expands all 11 AVX-512 variants and `avx512-v4` expands only `avx512f`, `avx512vl`, `avx512bw`, and `avx512dq`.

## Speed

Single-threaded release build on Linux x86-64 (50 iterations, 0 recovery steps):

- `isa-audit` self-scan (522 KB `.text`, 128,255 insns): **267.6 MiB/s** (~68.9M insns/s)
- `/usr/lib/libc.so.6` (1.69 MB `.text`, 379,408 insns): **255.6 MiB/s** (~60.2M insns/s)

## Limitations

- Static scan only: cannot inspect JITed, encrypted, or self-modifying code.
- Inline data tables placed inside `.text` without symbol markers can trigger byte-step resynchronization.
- Recursive directory walks (`-r`) intentionally skip symbolic links to avoid symlink loops and duplicate scans.
- x86-64 ELF64 and Unix `ar` (`.a`, including GNU thin `!<thin>`) archives only (no PE, Mach-O, or ARM64 yet).

## License

MIT. See [LICENSE](LICENSE).
