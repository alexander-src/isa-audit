use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::archive::{ARCHIVE_MAGIC, THIN_ARCHIVE_MAGIC};
use crate::macho::{sniff_macho_or_fat_file, CPU_TYPE_ARM64, CPU_TYPE_X86_64, MH_MAGIC_64};
use crate::pe::{sniff_coff64_object_file, sniff_pe32plus_file};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const SNIFF_BYTES: usize = 20;

/// Options controlling target discovery across files and directories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoverOptions {
    /// When true, recursively descend into real subdirectories (never following symlinks).
    pub recursive: bool,
    /// Glob patterns (`*`, `?`, `**`) excluding matching entries during directory walks.
    pub excludes: Vec<String>,
}

/// Result of discovering auditable x86-64 ELF64 binaries and Unix `.a` archives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredTargets {
    /// Auditable target file paths in deterministic lexicographical order per directory.
    pub files: Vec<PathBuf>,
    /// Number of non-matching files (scripts, docs, AArch64 ELFs, ELF32, etc.) skipped in directories.
    pub skipped_non_elf: usize,
    /// Number of directory entries skipped because they matched an `excludes` glob pattern.
    pub excluded: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathTok {
    DoubleStarSlash,
    DoubleStar,
    Star,
    Question,
    Lit(char),
}

fn normalize_glob_str(s: &str) -> String {
    let mut normalized = s.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized
}

/// Matches a path or filename against a zero-dependency glob supporting `*`, `?`, and `**`.
///
/// `*` and `?` do not cross `/` path separators; `**` matches across directory boundaries,
/// and `**/` matches zero or more directory prefixes. Backslashes are normalized to `/`.
pub fn path_glob_match(pattern: &str, path: &str) -> bool {
    let pat_norm = normalize_glob_str(pattern);
    let path_norm = normalize_glob_str(path);
    let p: Vec<char> = pat_norm.chars().collect();
    let t: Vec<char> = path_norm.chars().collect();

    let mut tokens: Vec<PathTok> = Vec::with_capacity(p.len());
    let mut i = 0usize;
    while i < p.len() {
        if p[i] == '*' && i + 1 < p.len() && p[i + 1] == '*' {
            let at_seg_start = i == 0 || p[i - 1] == '/';
            let mut j = i + 2;
            while j < p.len() && p[j] == '*' {
                j += 1;
            }
            if at_seg_start && j < p.len() && p[j] == '/' {
                tokens.push(PathTok::DoubleStarSlash);
                i = j + 1;
            } else {
                tokens.push(PathTok::DoubleStar);
                i = j;
            }
        } else if p[i] == '*' {
            tokens.push(PathTok::Star);
            i += 1;
        } else if p[i] == '?' {
            tokens.push(PathTok::Question);
            i += 1;
        } else {
            tokens.push(PathTok::Lit(p[i]));
            i += 1;
        }
    }

    let n = t.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;

    for tok in tokens {
        next.fill(false);
        match tok {
            PathTok::Lit(c) => {
                for j in 0..n {
                    if dp[j] && t[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
            PathTok::Question => {
                for j in 0..n {
                    if dp[j] && t[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            PathTok::Star => {
                next[0] = dp[0];
                for j in 0..n {
                    if dp[j + 1] || (next[j] && t[j] != '/') {
                        next[j + 1] = true;
                    }
                }
            }
            PathTok::DoubleStar => {
                let mut seen = false;
                for j in 0..=n {
                    seen |= dp[j];
                    next[j] = seen;
                }
            }
            PathTok::DoubleStarSlash => {
                let mut seen = false;
                for j in 0..=n {
                    if dp[j] {
                        next[j] = true;
                        seen = true;
                    }
                    if j < n && seen && t[j] == '/' {
                        next[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[n]
}

fn is_excluded(rel_path: &str, basename: &str, is_dir: bool, excludes: &[String]) -> bool {
    for raw_pat in excludes {
        let pat = normalize_glob_str(raw_pat);
        if pat.is_empty() {
            continue;
        }
        if path_glob_match(&pat, rel_path) || path_glob_match(&pat, basename) {
            return true;
        }
        if is_dir {
            if let Some(dir_pat) = pat.strip_suffix('/') {
                if !dir_pat.is_empty()
                    && (path_glob_match(dir_pat, rel_path) || path_glob_match(dir_pat, basename))
                {
                    return true;
                }
            }
            if let Some(dir_pat) = pat.strip_suffix("/**") {
                if !dir_pat.is_empty()
                    && (path_glob_match(dir_pat, rel_path) || path_glob_match(dir_pat, basename))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn normalized_rel_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    normalize_glob_str(&rel.to_string_lossy())
}

/// Returns true if `header` begins with a little-endian x86-64 or AArch64 ELF64 header,
/// a little-endian x86-64 or ARM64 64-bit Mach-O header, or a Unix static/thin archive
/// header (`!<arch>\n` / `!<thin>\n`).
///
/// Note: Mach-O Universal/Fat binaries (`0xCAFEBABE` / `0xCAFEBABF`) require inspecting the
/// `fat_arch` table and slice magics to disambiguate from Java `.class` files and are
/// validated by `sniff_file`.
pub fn is_auditable_header(header: &[u8]) -> bool {
    if header.starts_with(ARCHIVE_MAGIC) || header.starts_with(THIN_ARCHIVE_MAGIC) {
        return true;
    }
    if header.len() >= SNIFF_BYTES
        && &header[0..4] == ELF_MAGIC
        && header[4] == ELFCLASS64
        && header[5] == ELFDATA2LSB
    {
        let e_machine = u16::from_le_bytes([header[18], header[19]]);
        return matches!(e_machine, EM_X86_64 | EM_AARCH64 | EM_RISCV);
    }
    if header.len() >= 8 {
        let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        if magic_le == MH_MAGIC_64 {
            let cputype = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            return matches!(cputype, CPU_TYPE_X86_64 | CPU_TYPE_ARM64);
        }
    }
    false
}

/// Sniffs `path` to determine if it is an auditable ELF64, 64-bit Mach-O, validated
/// Universal/Fat Mach-O binary, 64-bit Windows PE32+ binary, or Unix `.a` archive
/// (skipping Java `.class` files and non-PE DOS `MZ` files).
pub fn sniff_file(path: &Path) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; SNIFF_BYTES];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    if is_auditable_header(&buf[..filled]) {
        return Ok(true);
    }
    if sniff_macho_or_fat_file(&mut file, &buf[..filled])? {
        return Ok(true);
    }
    if sniff_pe32plus_file(&mut file, &buf[..filled])? {
        return Ok(true);
    }
    sniff_coff64_object_file(&mut file, &buf[..filled])
}

/// Expands explicit file and directory paths into a deterministic list of auditable targets.
///
/// Explicit non-directory file arguments are returned directly without header filtering so
/// invalid explicit files still surface strict parse errors. Inside directories, entries are
/// inspected via `fs::symlink_metadata` (never descending into symlinked directories or
/// following file symlinks) and non-matching files are counted in `skipped_non_elf`.
pub fn discover_targets(
    inputs: &[PathBuf],
    opts: &DiscoverOptions,
) -> Result<DiscoveredTargets, String> {
    let mut out = DiscoveredTargets::default();
    for input in inputs {
        let meta = fs::metadata(input)
            .map_err(|e| format!("failed to access '{}': {e}", input.display()))?;
        if meta.is_dir() {
            walk_dir(input, input, opts.recursive, &opts.excludes, &mut out)?;
        } else {
            out.files.push(input.clone());
        }
    }
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    recursive: bool,
    excludes: &[String],
    out: &mut DiscoveredTargets,
) -> Result<(), String> {
    let read_dir = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry
            .map_err(|e| format!("failed to read directory entry in '{}': {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to inspect '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = normalized_rel_path(root, &path);
        let basename = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        if meta.is_dir() {
            if recursive {
                if !excludes.is_empty() && is_excluded(&rel, &basename, true, excludes) {
                    out.excluded += 1;
                    continue;
                }
                walk_dir(root, &path, true, excludes, out)?;
            }
            continue;
        }
        if !excludes.is_empty() && is_excluded(&rel, &basename, false, excludes) {
            out.excluded += 1;
            continue;
        }
        if !meta.is_file() {
            out.skipped_non_elf += 1;
            continue;
        }
        let auditable =
            sniff_file(&path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        if auditable {
            out.files.push(path);
        } else {
            out.skipped_non_elf += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_elf_header(ei_class: u8, ei_data: u8, e_machine: u16) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = ei_class;
        buf[5] = ei_data;
        buf[6] = 1;
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf
    }

    #[test]
    fn sniffs_x86_64_aarch64_elf64_and_archives_and_rejects_other_formats() {
        assert!(is_auditable_header(&fake_elf_header(2, 1, 62)));
        assert!(is_auditable_header(&fake_elf_header(2, 1, 183)));
        assert!(is_auditable_header(&fake_elf_header(2, 1, 243)));
        assert!(is_auditable_header(b"!<arch>\nrest"));
        assert!(is_auditable_header(b"!<thin>\nrest"));

        // Reject PowerPC64 ELF64, ELF32 x86, big-endian ELF64, short buffers, and plain text.
        assert!(!is_auditable_header(&fake_elf_header(2, 1, 21)));
        assert!(!is_auditable_header(&fake_elf_header(1, 1, 3)));
        assert!(!is_auditable_header(&fake_elf_header(2, 2, 62)));
        assert!(!is_auditable_header(b"\x7fELF\x02\x01"));
        assert!(!is_auditable_header(b"#!/bin/sh\necho hi\n"));
        assert!(!is_auditable_header(b""));
    }

    #[test]
    fn discovers_directory_targets_deterministically_and_respects_recursive_flag() {
        let root = std::env::temp_dir().join(format!("isa_audit_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("nested");
        fs::create_dir_all(&sub).expect("create walk test dirs");

        let top_elf = root.join("b_top.elf");
        let top_ar = root.join("a_lib.a");
        let top_thin = root.join("c_thin.a");
        let top_arm = root.join("d_arm64.elf");
        let top_txt = root.join("notes.txt");
        let top_ppc64 = root.join("ppc64.elf");
        let top_elf32 = root.join("x86_32.elf");
        let nested_elf = sub.join("deep.elf");
        let nested_doc = sub.join("readme.md");

        fs::write(&top_elf, fake_elf_header(2, 1, 62)).unwrap();
        fs::write(&top_ar, b"!<arch>\n").unwrap();
        fs::write(&top_thin, b"!<thin>\n").unwrap();
        fs::write(&top_arm, fake_elf_header(2, 1, 183)).unwrap();
        fs::write(&top_txt, b"plain text file\n").unwrap();
        fs::write(&top_ppc64, fake_elf_header(2, 1, 21)).unwrap();
        fs::write(&top_elf32, fake_elf_header(1, 1, 3)).unwrap();
        fs::write(&nested_elf, fake_elf_header(2, 1, 62)).unwrap();
        fs::write(&nested_doc, b"# docs\n").unwrap();

        // Non-recursive walk inspects only top-level files in sorted order.
        let flat = discover_targets(
            std::slice::from_ref(&root),
            &DiscoverOptions {
                recursive: false,
                ..DiscoverOptions::default()
            },
        )
        .expect("flat discover");
        assert_eq!(
            flat.files,
            vec![
                top_ar.clone(),
                top_elf.clone(),
                top_thin.clone(),
                top_arm.clone()
            ]
        );
        assert_eq!(flat.skipped_non_elf, 3);
        assert_eq!(flat.excluded, 0);

        // Recursive walk descends into real subdirectories in deterministic sorted order.
        let deep = discover_targets(
            std::slice::from_ref(&root),
            &DiscoverOptions {
                recursive: true,
                ..DiscoverOptions::default()
            },
        )
        .expect("recursive discover");
        assert_eq!(
            deep.files,
            vec![top_ar, top_elf, top_thin, top_arm, nested_elf]
        );
        assert_eq!(deep.skipped_non_elf, 4);
        assert_eq!(deep.excluded, 0);

        // Explicit non-directory invalid file is preserved without header filtering.
        let explicit = discover_targets(
            std::slice::from_ref(&top_txt),
            &DiscoverOptions {
                recursive: false,
                ..DiscoverOptions::default()
            },
        )
        .expect("explicit file discover");
        assert_eq!(explicit.files, vec![top_txt]);
        assert_eq!(explicit.skipped_non_elf, 0);
        assert_eq!(explicit.excluded, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_glob_match_supports_star_question_and_doublestar() {
        assert!(path_glob_match("*.debug", "app.debug"));
        assert!(!path_glob_match("*.debug", "sub/app.debug"));
        assert!(path_glob_match("lib?.so", "lib1.so"));
        assert!(!path_glob_match("lib?.so", "lib12.so"));
        assert!(!path_glob_match("lib?.so", "lib/.so"));

        assert!(path_glob_match("tests/*", "tests/unit.elf"));
        assert!(!path_glob_match("tests/*", "tests/sub/unit.elf"));
        assert!(path_glob_match("tests/**", "tests/unit.elf"));
        assert!(path_glob_match("tests/**", "tests/sub/deep/unit.elf"));
        assert!(!path_glob_match("tests/**", "tests"));

        assert!(path_glob_match("**/foo.elf", "foo.elf"));
        assert!(path_glob_match("**/foo.elf", "a/foo.elf"));
        assert!(path_glob_match("**/foo.elf", "a/b/c/foo.elf"));
        assert!(!path_glob_match("**/foo.elf", "barfoo.elf"));

        assert!(path_glob_match("a/**/b.elf", "a/b.elf"));
        assert!(path_glob_match("a/**/b.elf", "a/x/y/b.elf"));
        assert!(!path_glob_match("a/**/b.elf", "a/xb.elf"));

        // Windows backslash normalization
        assert!(path_glob_match("tests\\**\\*.o", "tests\\sub\\k.o"));
    }

    #[test]
    fn excludes_matching_basenames_relative_paths_and_subtrees_during_walk() {
        let root = std::env::temp_dir().join(format!("isa_audit_walk_excl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let tests_dir = root.join("tests");
        let deep_vendor = root.join("src").join("vendor").join("nested");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::create_dir_all(&deep_vendor).unwrap();

        let keep_main = root.join("app.elf");
        let skip_debug = root.join("app.debug");
        let skip_test = tests_dir.join("unit.elf");
        let keep_src = root.join("src").join("core.elf");
        let skip_vendor = deep_vendor.join("third_party.elf");

        for p in [&keep_main, &skip_debug, &skip_test, &keep_src, &skip_vendor] {
            fs::write(p, fake_elf_header(2, 1, 62)).unwrap();
        }

        let res = discover_targets(
            std::slice::from_ref(&root),
            &DiscoverOptions {
                recursive: true,
                excludes: vec![
                    "*.debug".to_string(),
                    "tests/*".to_string(),
                    "**/vendor/**".to_string(),
                ],
            },
        )
        .expect("discover with excludes");

        assert_eq!(res.files, vec![keep_main, keep_src]);
        assert_eq!(res.skipped_non_elf, 0);
        assert!(res.excluded >= 3);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlinked_directory_cycles_and_file_symlinks_during_walk() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("isa_audit_walk_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("sub");
        fs::create_dir_all(&sub).expect("create symlink walk dirs");

        let real_elf = root.join("real.elf");
        fs::write(&real_elf, fake_elf_header(2, 1, 62)).unwrap();

        // Create a directory symlink loop back to root AND a file symlink alias to real.elf.
        symlink(&root, sub.join("loop_back")).expect("create dir symlink loop");
        symlink(&real_elf, root.join("alias.elf")).expect("create file symlink");

        let discovered = discover_targets(
            std::slice::from_ref(&root),
            &DiscoverOptions {
                recursive: true,
                ..DiscoverOptions::default()
            },
        )
        .expect("recursive walk must terminate safely with symlink loop");
        assert_eq!(discovered.files, vec![real_elf]);
        assert_eq!(discovered.skipped_non_elf, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
