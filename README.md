# isa-audit

Static x86-64, AArch64, and RISC-V 64 ELF64, Mach-O, and PE32+ instruction auditor written in safe Rust with zero dependencies.

![demo](assets/demo.png)

## Why

A single stray `FMA3`, `AVX2`, `AVX-512`, `ARM-SVE`, or `RV-V` instruction inside a rarely hit error path crashes older CPUs with `SIGILL` in production. Running tests only exercises code paths that actually execute.

`isa-audit` scans every executable section across x86-64, AArch64, and RISC-V 64 ELF64 binaries (`SHF_EXECINSTR`, with `PT_LOAD` fallback on section-stripped files), little-endian 64-bit Mach-O binaries (`LC_SEGMENT_64` and `LC_SYMTAB`), macOS Universal/Fat containers (`FAT_MAGIC` / `FAT_MAGIC_64`), Windows 64-bit PE32+ binaries and COFF `.obj` objects (`AMD64`/`ARM64` `.exe`, `.dll`, and `.obj`, with Export Directory and COFF symbol tables), Unix `ar` (`.a` and GNU thin `!<thin>`) and Windows `.lib` static archives, and directory trees (`-r`). It resyncs at function symbol boundaries and reports the exact file, archive member or Fat slice, virtual address, symbol offset, and raw bytes of any forbidden instruction.

## Usage

Grab a prebuilt binary (with bundled `isa-audit.1` manpage) from [Releases](https://github.com/alexander-src/isa-audit/releases), or build from source (`cargo build --release`, ~1s offline):

```bash
# Inspect ISA extensions in an x86-64, AArch64, or RISC-V 64 binary, .a archive, or directory tree
isa-audit scan /path/to/binary --by-symbol --top-symbols 15
isa-audit scan /path/to/binary --show-offsets --show-bytes --max-samples 5
isa-audit scan -r ./build/ --exclude "*.debug" --format json
isa-audit scan -r ./dist/ --format csv --out audit.csv
isa-audit scan -r ./dist/ --summary --top 10
isa-audit check ./build/libvendor.a --target x86-64-v3 --member "core_*.o" --exclude-member "*_avx512.o"

# Fail CI if any instruction exceeds an x86-64, AArch64, or RISC-V 64 target profile (or the local CPU)
isa-audit host --format json
isa-audit host --format toml --profile-name prod-node --out isa-audit.toml
isa-audit check ./build/app --target host
isa-audit check ./build/app --target avx-no-fma
isa-audit check ./build/app --target x86-64-v2 --allow aes,pclmulqdq
isa-audit check -r ./dist/arm64/ --target graviton3 --fail-fast --format github
isa-audit check ./dist/app-riscv64 --target rva22u64 --by-symbol
isa-audit check ./dist/macos-universal --arch x86-64 --target x86-64-v3
isa-audit check ./dist/native.dll --target x86-64-v3 --by-symbol

# Generate a starter isa-audit.toml, inspect custom fleet profiles, and exempt runtime-dispatched symbols or IFUNCs
isa-audit init
isa-audit check -c isa-audit.toml --target prod-fleet --ignore-ifunc --allow-symbol "*_avx2=avx,avx2" ./build/app
isa-audit profiles -c isa-audit.toml
isa-audit explain prod-fleet -c isa-audit.toml

# Decode once and render a multi-profile compatibility matrix across built-in and custom profiles
isa-audit matrix ./build/app -c isa-audit.toml
isa-audit matrix -r ./dist/ --profiles x86-64-v2,x86-64-v3,x86-64-v4 --format html --theme dark --out matrix.html
isa-audit matrix -r ./dist/ -c isa-audit.toml --format csv --out matrix.csv

# Fail CI if a new build or release directory introduces unexpected ISA extensions
isa-audit diff ./build/before.elf ./build/after.elf --by-symbol --fail-on-regression
isa-audit diff -r ./release-old/ ./release-new/ --ignore avx2 --format markdown --out diff.md
isa-audit diff ./build/before.elf ./build/after.elf --format sarif --out diff.sarif --fail-on-regression
isa-audit diff -r ./release-old/ ./release-new/ --format csv --out diff.csv

# Save a JSON ISA baseline in CI and diff later builds or ratchet legacy check debt without archiving old binaries
isa-audit scan ./build/app --by-symbol --format json --out baseline.json
isa-audit check ./build/app --target x86-64-v3 --baseline baseline.json
isa-audit diff baseline.json ./build/app --by-symbol --format html --out diff.html --fail-on-regression
isa-audit scan -r ./dist/ --format json --out dist-baseline.json
isa-audit diff dist-baseline.json ./dist/ -r --fail-on-regression
isa-audit baseline-diff old-baseline.json new-baseline.json --match-by basename --fail-on-regression
isa-audit baseline-diff old-baseline.json - --strict-extensions --format csv < new-baseline.json

# Emit self-contained HTML reports, JUnit XML (GitLab CI/Jenkins/Azure DevOps), SARIF, or JSON benchmarks
isa-audit scan ./build/app --by-symbol --top-symbols 20 --format html --out isa-report.html
isa-audit check ./build/libvendor.a --target x86-64-v3 --format junit --out isa-junit.xml
isa-audit check ./build/app --forbid fma3,avx2,avx512 --format sarif --out isa.sarif
isa-audit bench ./build/app --iterations 50 --section .text --format json
isa-audit bench --arch all --iterations 20 --format csv --out bench.csv

# Inspect built-in profiles, look up CPU generations and compiler flags, or emit completions/manpage
isa-audit profiles --format markdown
isa-audit profiles -c isa-audit.toml --format csv --out profiles.csv
isa-audit explain avx512bf16
isa-audit explain graviton3 --format json
isa-audit explain --list --format markdown --out isa-reference.md
isa-audit explain --list -c isa-audit.toml --format csv --out isa-reference.csv
isa-audit completions bash --out /etc/bash_completion.d/isa-audit
isa-audit completions powershell --out isa-audit.ps1
isa-audit man --out /usr/local/share/man/man1/isa-audit.1
```

Exit codes: `0` pass, `1` policy violation or regression, `2` CLI, config, architecture mismatch, I/O, archive, or malformed binary error.

## GitHub Action

Use the composite action (`action.yml`) in CI to verify release checksums against `SHA256SUMS.txt`, enforce target profiles, and emit GitHub annotations, step summaries, SARIF, HTML, JUnit XML, or JSON reports:

```yaml
- uses: alexander-src/isa-audit@v0.17.0
  with:
    version: v0.17.0
    paths: ./target/release/my-app
    target: x86-64-v3
    by-symbol: 'true'
    show-offsets: 'true'
    sarif-file: isa-audit.sarif
    html-file: isa-audit.html
```

## Configuration

Pass `-c isa-audit.toml` (or `--config`) to `scan`, `check`, `profiles`, or `explain` to keep policy rules and custom fleet profiles in version control. Define reusable fleet targets with `[profiles.<name>]` (`extends` another built-in or custom profile with cycle detection, or set `arch` to define a profile from scratch; `forbid` subtracts inherited extensions). CLI flags override config scalar values (`target`, `section`, `max_findings`) and append to `allow_symbols` and `exclude`.

```toml
target = "prod-fleet"
section = ".text"
max_findings = 100
exclude = ["*.debug", "tests/*"]
ignore_ifunc = true

[profiles.prod-fleet]
extends = "x86-64-v3"
allow = ["sha", "avx-vnni"]
forbid = ["bmi2"]
description = "Internal production server fleet"

[allow_symbols]
"*_avx2" = ["avx", "avx2", "fma3"]
"dispatch_*" = "*"
```

## Profiles

### x86-64

| Profile | Aliases | Allowed Extensions |
| :--- | :--- | :--- |
| `x86-64-v1` | `x86-64`, `v1`, `baseline` | Baseline SSE, SSE2 |
| `x86-64-v2` | `v2` | v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B |
| `avx-no-fma` | `avx`, `sandybridge` | v2 + AVX, AES-NI, PCLMULQDQ |
| `x86-64-v3` | `v3` | v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE, AES-NI, PCLMULQDQ |
| `x86-64-v4` | `v4` | v3 + AVX-512F, VL, BW, DQ, CD |
| `icelake` | `icelake-server` | v4 + VAES, VPCLMULQDQ, SHA, RDPID, RDRAND, RDSEED, ADX, FSGSBASE, GFNI, AVX-512 VNNI/VBMI/VBMI2/BITALG/VPOPCNTDQ/IFMA |
| `zen4` | `genoa` | icelake + AVX-512BF16 |
| `zen5` | `turin` | zen4 + AVX-VNNI |
| `sapphirerapids` | `emeraldrapids` | zen5 + AVX-512FP16 |

### AArch64

| Profile | Aliases | Allowed Extensions |
| :--- | :--- | :--- |
| `armv8.0-a` | `armv8-a`, `cortex-a53` | Baseline ARMv8.0-A (NEON/FP) |
| `armv8.1-a` | | armv8.0-a + CRC32, LSE, RDM |
| `armv8.2-a` | `neoverse-n1`, `graviton2` | armv8.1-a + AES, PMULL, SHA2, FP16, DOTPROD, RCPC |
| `armv8.4-a` | | armv8.2-a + SHA3, PAUTH |
| `neoverse-v1` | `graviton3` | armv8.4-a + BF16, I8MM, SVE |
| `neoverse-v2` | `graviton4` | neoverse-v1 + BTI, SVE2 |

### RISC-V 64

| Profile | Aliases | Allowed Extensions |
| :--- | :--- | :--- |
| `rv64gc` | `rv64imafdc` | Baseline RV64GC (I, M, A, F, D, C) |
| `rva20u64` | `rva20` | RVA20U64 application profile (RV64GC floor) |
| `rva22u64` | `rva22` | rva20u64 + Zba, Zbb, Zbs, Zfh/Zfhmin |
| `rva23u64` | `rva23` | rva22u64 + V (RVV 1.0), Zicond, Zcb |

`isa-audit` tracks 73 ISA feature variants across 3 CPU architectures (44 x86-64, 17 AArch64, 12 RISC-V 64) and 19 built-in profiles (9 x86-64, 6 AArch64, 4 RISC-V 64), plus custom `[profiles.<name>]` definitions in `isa-audit.toml`. In `--allow`, `--forbid`, and `--ignore`, `avx512` expands all 13 AVX-512 variants, `avx512-v4` expands `avx512f`, `avx512vl`, `avx512bw`, `avx512dq`, and `avx512cd`, `bmi` expands `bmi1` and `bmi2`, `rv-b` (`bitmanip`) expands `rv-zba`, `rv-zbb`, and `rv-zbs`, and `rv-zkn` (`zkn`) expands `rv-zknd`, `rv-zkne`, and `rv-zknh`.

## Speed

Release build on Linux x86-64 (measured with `oa compare`, `pairs=11`, `warmup=2`, bit-for-bit identical output):

- `/usr/lib/libLLVM.so.23.1` (148 MiB, 78.7 MiB `.text`, 19.3M insns):
  - `scan --format json`: **34.93 ms** multi-core (**3,389.4 MiB/s**, 99.1 MiB peak RSS); **129.18 ms** single-core (**641.0 MiB/s**)
  - `scan --by-symbol --format json`: **48.46 ms** multi-core (108.5 MiB peak RSS)
  - `check --target icelake --format json`: **34.08 ms** multi-core (100.1 MiB peak RSS)
- 16 MiB AArch64 ELF `scan --format json` (single-core): **7.51 ms**
- 16 MiB RISC-V 64 ELF (mixed 16-bit RVC and 32-bit RV64):
  - `scan --format json` (single-core): **12.77 ms** (**1.93x** faster, identical SHA-256)
  - `bench --iterations 20`: **41.79 ms** multi-core (**8,289 MiB/s**, **1.82x** faster); **191.53 ms** single-core (**2.21x** faster)

## Limitations

- Static scan only: cannot inspect JITed, encrypted, or self-modifying code.
- Inline data tables placed inside `.text` without symbol markers can trigger byte-step resynchronization.
- Recursive directory walks (`-r`) skip symbolic links to avoid symlink loops and duplicate scans.
- Supports 64-bit x86-64, AArch64, and RISC-V 64 ELF64 binaries, little-endian 64-bit Mach-O and Universal/Fat binaries, Windows 64-bit PE32+ binaries and COFF `.obj` objects (`.exe`/`.dll`/`.obj`), and Unix `ar` / Windows `.lib` (including GNU thin `!<thin>`) static archives (no 32-bit ELF32/Mach-O32/PE32).

## License

MIT. See [LICENSE](LICENSE).
