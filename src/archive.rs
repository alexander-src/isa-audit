use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const ARCHIVE_MAGIC: &[u8; 8] = b"!<arch>\n";
pub const THIN_ARCHIVE_MAGIC: &[u8; 8] = b"!<thin>\n";
/// Hard upper bound on archive member count to prevent unbounded allocation on crafted inputs.
pub const MAX_ARCHIVE_MEMBERS: usize = 100_000;
const MEMBER_HEADER_SIZE: usize = 60;
const HEADER_END_MAGIC: &[u8; 2] = b"\x60\n";

/// Errors produced while parsing a Unix `ar` (`.a`) static archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    TooSmall,
    InvalidMagic,
    ThinArchiveUnsupported,
    TruncatedHeader {
        offset: usize,
    },
    InvalidHeaderEnd {
        offset: usize,
    },
    InvalidMemberSize {
        offset: usize,
    },
    TruncatedMember {
        name: String,
        offset: usize,
        declared: usize,
        available: usize,
    },
    InvalidExtendedName {
        offset: usize,
    },
    BsdNameLengthExceedsSize {
        offset: usize,
        name_len: usize,
        member_size: usize,
    },
    UnsafeThinMemberPath {
        name: String,
    },
    MissingThinMember {
        name: String,
        path: String,
    },
    ThinMemberIo {
        name: String,
        message: String,
    },
    TooManyMembers {
        limit: usize,
    },
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "file smaller than 8-byte ar archive header"),
            Self::InvalidMagic => write!(f, "invalid ar magic (expected '!<arch>\\n' or '!<thin>\\n')"),
            Self::ThinArchiveUnsupported => write!(
                f,
                "thin ar archives ('!<thin>\\n') require a filesystem base path (use read_archive_path or audit_path)"
            ),
            Self::TruncatedHeader { offset } => {
                write!(f, "truncated 60-byte ar member header at offset 0x{offset:x}")
            }
            Self::InvalidHeaderEnd { offset } => {
                write!(f, "invalid ar member header terminator at offset 0x{offset:x}")
            }
            Self::InvalidMemberSize { offset } => {
                write!(f, "invalid decimal member size at offset 0x{offset:x}")
            }
            Self::TruncatedMember {
                name,
                offset,
                declared,
                available,
            } => write!(
                f,
                "archive member '{name}' at offset 0x{offset:x} declares {declared} bytes but only {available} remain"
            ),
            Self::InvalidExtendedName { offset } => {
                write!(f, "invalid GNU extended filename reference at offset 0x{offset:x}")
            }
            Self::BsdNameLengthExceedsSize {
                offset,
                name_len,
                member_size,
            } => write!(
                f,
                "BSD extended name length {name_len} exceeds member size {member_size} at offset 0x{offset:x}"
            ),
            Self::UnsafeThinMemberPath { name } => {
                write!(f, "thin archive member path '{name}' escapes archive directory")
            }
            Self::MissingThinMember { name, path } => {
                write!(f, "thin archive member '{name}' not found at '{path}'")
            }
            Self::ThinMemberIo { name, message } => {
                write!(f, "failed to read thin archive member '{name}': {message}")
            }
            Self::TooManyMembers { limit } => {
                write!(f, "archive exceeds maximum supported member count ({limit})")
            }
        }
    }
}

impl std::error::Error for ArchiveError {}

/// Returns true if `data` starts with a standard or thin Unix `ar` archive header.
pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(ARCHIVE_MAGIC) || data.starts_with(THIN_ARCHIVE_MAGIC)
}

/// Returns true if `data` starts with a GNU thin archive header (`!<thin>\n`).
pub fn is_thin_archive(data: &[u8]) -> bool {
    data.starts_with(THIN_ARCHIVE_MAGIC)
}

/// A single regular member extracted from a Unix `ar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMember<'a> {
    pub name: String,
    pub data: &'a [u8],
}

/// Parsed view over a Unix `ar` (`.a`) archive without copying member payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive<'a> {
    pub members: Vec<ArchiveMember<'a>>,
}

/// Metadata for a single external member declared in a GNU thin archive (`!<thin>\n`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThinArchiveMember {
    pub name: String,
    pub declared_size: usize,
}

/// Parsed header table of a GNU thin archive (`!<thin>\n`) without reading member files from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThinArchive {
    pub members: Vec<ThinArchiveMember>,
}

/// A regular member extracted from a standard or thin Unix `ar` archive with owned bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedArchiveMember {
    pub name: String,
    pub data: Vec<u8>,
}

/// Owned representation of a standard (`!<arch>\n`) or thin (`!<thin>\n`) Unix `ar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedArchive {
    pub members: Vec<OwnedArchiveMember>,
}

impl OwnedArchive {
    /// Parses a GNU thin archive (`!<thin>\n`) and resolves its external member files relative to `base_dir`.
    pub fn from_thin_bytes(data: &[u8], base_dir: &Path) -> Result<Self, ArchiveError> {
        let thin = ThinArchive::parse(data)?;
        if thin.members.is_empty() {
            return Ok(Self {
                members: Vec::new(),
            });
        }
        let canon_base = fs::canonicalize(base_dir).map_err(|e| ArchiveError::ThinMemberIo {
            name: base_dir.display().to_string(),
            message: e.to_string(),
        })?;
        let mut members = Vec::with_capacity(thin.members.len());
        for entry in thin.members {
            let resolved = resolve_thin_member_path(base_dir, &canon_base, &entry.name)?;
            let bytes = fs::read(&resolved).map_err(|e| ArchiveError::ThinMemberIo {
                name: entry.name.clone(),
                message: e.to_string(),
            })?;
            members.push(OwnedArchiveMember {
                name: entry.name,
                data: bytes,
            });
        }
        Ok(Self { members })
    }

    /// Borrows this owned archive as an `Archive<'_>` view.
    pub fn as_archive(&self) -> Archive<'_> {
        Archive {
            members: self
                .members
                .iter()
                .map(|m| ArchiveMember {
                    name: m.name.clone(),
                    data: m.data.as_slice(),
                })
                .collect(),
        }
    }
}

/// Reads a standard (`!<arch>\n`) or GNU thin (`!<thin>\n`) archive from `path`,
/// resolving thin archive member payloads relative to `path`'s parent directory.
pub fn read_archive_path(path: &Path) -> Result<OwnedArchive, ArchiveError> {
    let raw = fs::read(path).map_err(|e| ArchiveError::ThinMemberIo {
        name: path.display().to_string(),
        message: e.to_string(),
    })?;
    if is_thin_archive(&raw) {
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        OwnedArchive::from_thin_bytes(&raw, base_dir)
    } else {
        let archive = Archive::parse(&raw)?;
        Ok(OwnedArchive {
            members: archive
                .members
                .into_iter()
                .map(|m| OwnedArchiveMember {
                    name: m.name,
                    data: m.data.to_vec(),
                })
                .collect(),
        })
    }
}

fn is_symbol_table_name(raw_trimmed: &str) -> bool {
    matches!(
        raw_trimmed,
        "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED" | "__.SYMDEF_64" | "__.SYMDEF_64 SORTED"
    )
}

fn parse_gnu_strtab_offset(off_str: &str, header_off: usize) -> Result<usize, ArchiveError> {
    // GNU binutils thin archives may include a trailing '/' at byte 15 (e.g. "/5             /").
    let digits = off_str.trim().trim_end_matches('/').trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ArchiveError::InvalidExtendedName { offset: header_off });
    }
    digits
        .parse::<usize>()
        .map_err(|_| ArchiveError::InvalidExtendedName { offset: header_off })
}

fn resolve_gnu_extended_name(
    strtab: Option<&[u8]>,
    str_off: usize,
    header_off: usize,
) -> Result<String, ArchiveError> {
    let table = strtab.ok_or(ArchiveError::InvalidExtendedName { offset: header_off })?;
    if str_off >= table.len() {
        return Err(ArchiveError::InvalidExtendedName { offset: header_off });
    }
    let slice = &table[str_off..];
    // GNU `//` entries end with `/\n` (or `\n` / NUL on some toolchains).
    // Preserve internal slashes for directory paths such as `subdir/nested/foo.o/`.
    let end = slice
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(slice.len());
    if end == 0 {
        return Err(ArchiveError::InvalidExtendedName { offset: header_off });
    }
    let raw = std::str::from_utf8(&slice[..end])
        .map_err(|_| ArchiveError::InvalidExtendedName { offset: header_off })?
        .trim_end();
    let name = raw.strip_suffix('/').unwrap_or(raw).trim_end();
    if name.is_empty() {
        return Err(ArchiveError::InvalidExtendedName { offset: header_off });
    }
    Ok(name.to_string())
}

fn resolve_thin_member_path(
    base_dir: &Path,
    canon_base: &Path,
    member_name: &str,
) -> Result<PathBuf, ArchiveError> {
    if member_name.is_empty()
        || member_name.starts_with('/')
        || member_name.contains('\\')
        || member_name.contains('\0')
    {
        return Err(ArchiveError::UnsafeThinMemberPath {
            name: member_name.to_string(),
        });
    }

    let mut rel = PathBuf::new();
    for seg in member_name.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ArchiveError::UnsafeThinMemberPath {
                name: member_name.to_string(),
            });
        }
        if seg.as_bytes().get(1) == Some(&b':') && seg.as_bytes()[0].is_ascii_alphabetic() {
            return Err(ArchiveError::UnsafeThinMemberPath {
                name: member_name.to_string(),
            });
        }
        rel.push(seg);
    }

    if rel.as_os_str().is_empty() {
        return Err(ArchiveError::UnsafeThinMemberPath {
            name: member_name.to_string(),
        });
    }

    let candidate = base_dir.join(&rel);
    let canon_target = fs::canonicalize(&candidate).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ArchiveError::MissingThinMember {
                name: member_name.to_string(),
                path: candidate.display().to_string(),
            }
        } else {
            ArchiveError::ThinMemberIo {
                name: member_name.to_string(),
                message: e.to_string(),
            }
        }
    })?;

    if !canon_target.starts_with(canon_base) {
        return Err(ArchiveError::UnsafeThinMemberPath {
            name: member_name.to_string(),
        });
    }

    let meta = fs::metadata(&canon_target).map_err(|e| ArchiveError::ThinMemberIo {
        name: member_name.to_string(),
        message: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(ArchiveError::ThinMemberIo {
            name: member_name.to_string(),
            message: "target is not a regular file".to_string(),
        });
    }

    Ok(canon_target)
}

fn parse_member_header(
    data: &[u8],
    header_off: usize,
) -> Result<(&str, usize, usize), ArchiveError> {
    let header_end = header_off
        .checked_add(MEMBER_HEADER_SIZE)
        .ok_or(ArchiveError::TruncatedHeader { offset: header_off })?;
    if header_end > data.len() {
        return Err(ArchiveError::TruncatedHeader { offset: header_off });
    }
    let header = &data[header_off..header_end];
    if &header[58..60] != HEADER_END_MAGIC {
        return Err(ArchiveError::InvalidHeaderEnd { offset: header_off });
    }

    let raw_name = std::str::from_utf8(&header[0..16])
        .map_err(|_| ArchiveError::InvalidExtendedName { offset: header_off })?;
    let size_str = std::str::from_utf8(&header[48..58])
        .map_err(|_| ArchiveError::InvalidMemberSize { offset: header_off })?
        .trim();
    if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ArchiveError::InvalidMemberSize { offset: header_off });
    }
    let member_size = size_str
        .parse::<usize>()
        .map_err(|_| ArchiveError::InvalidMemberSize { offset: header_off })?;

    Ok((raw_name, member_size, header_end))
}

fn slice_inline_payload<'a>(
    data: &'a [u8],
    raw_name: &str,
    header_off: usize,
    payload_start: usize,
    member_size: usize,
) -> Result<(&'a [u8], usize), ArchiveError> {
    let available = data.len() - payload_start;
    let payload_end =
        payload_start
            .checked_add(member_size)
            .ok_or_else(|| ArchiveError::TruncatedMember {
                name: raw_name.trim_end().to_string(),
                offset: header_off,
                declared: member_size,
                available,
            })?;
    if payload_end > data.len() {
        return Err(ArchiveError::TruncatedMember {
            name: raw_name.trim_end().to_string(),
            offset: header_off,
            declared: member_size,
            available,
        });
    }
    let payload = &data[payload_start..payload_end];
    let mut next_pos = payload_end;
    if member_size % 2 == 1 && next_pos < data.len() {
        next_pos += 1;
    }
    Ok((payload, next_pos))
}

impl ThinArchive {
    /// Parses a GNU thin archive (`!<thin>\n`) header table, consuming inline special members
    /// (`/` symbol tables and `//` string tables) and recording external member paths.
    pub fn parse(data: &[u8]) -> Result<Self, ArchiveError> {
        if data.len() < THIN_ARCHIVE_MAGIC.len() {
            return Err(ArchiveError::TooSmall);
        }
        if !data.starts_with(THIN_ARCHIVE_MAGIC) {
            return Err(ArchiveError::InvalidMagic);
        }

        let mut members = Vec::new();
        let mut gnu_strtab: Option<&[u8]> = None;
        let mut pos = THIN_ARCHIVE_MAGIC.len();
        let mut entry_count = 0usize;

        while pos < data.len() {
            entry_count += 1;
            if entry_count > MAX_ARCHIVE_MEMBERS {
                return Err(ArchiveError::TooManyMembers {
                    limit: MAX_ARCHIVE_MEMBERS,
                });
            }
            let header_off = pos;
            let (raw_name, member_size, header_end) = parse_member_header(data, header_off)?;
            let trimmed = raw_name.trim_end();

            if trimmed == "//" || is_symbol_table_name(trimmed) {
                let (payload, next_pos) =
                    slice_inline_payload(data, raw_name, header_off, header_end, member_size)?;
                pos = next_pos;
                if trimmed == "//" {
                    gnu_strtab = Some(payload);
                }
                continue;
            }

            // External thin-archive members store no inline payload after the 60-byte header.
            pos = header_end;

            if trimmed.starts_with("#1/") {
                return Err(ArchiveError::InvalidExtendedName { offset: header_off });
            }

            let name = if let Some(off_str) = trimmed.strip_prefix('/') {
                let str_off = parse_gnu_strtab_offset(off_str, header_off)?;
                resolve_gnu_extended_name(gnu_strtab, str_off, header_off)?
            } else {
                let inline = trimmed.strip_suffix('/').unwrap_or(trimmed).trim_end();
                if inline.is_empty() {
                    return Err(ArchiveError::InvalidExtendedName { offset: header_off });
                }
                inline.to_string()
            };

            members.push(ThinArchiveMember {
                name,
                declared_size: member_size,
            });
        }

        Ok(Self { members })
    }
}

impl<'a> Archive<'a> {
    /// Parses a GNU or BSD Unix `ar` archive, skipping symbol tables and resolving extended names.
    pub fn parse(data: &'a [u8]) -> Result<Self, ArchiveError> {
        if data.len() < ARCHIVE_MAGIC.len() {
            return Err(ArchiveError::TooSmall);
        }
        if data.starts_with(THIN_ARCHIVE_MAGIC) {
            return Err(ArchiveError::ThinArchiveUnsupported);
        }
        if !data.starts_with(ARCHIVE_MAGIC) {
            return Err(ArchiveError::InvalidMagic);
        }

        let mut members = Vec::new();
        let mut gnu_strtab: Option<&'a [u8]> = None;
        let mut pos = ARCHIVE_MAGIC.len();
        let mut entry_count = 0usize;

        while pos < data.len() {
            entry_count += 1;
            if entry_count > MAX_ARCHIVE_MEMBERS {
                return Err(ArchiveError::TooManyMembers {
                    limit: MAX_ARCHIVE_MEMBERS,
                });
            }
            let header_off = pos;
            let (raw_name, member_size, header_end) = parse_member_header(data, header_off)?;
            let (payload, next_pos) =
                slice_inline_payload(data, raw_name, header_off, header_end, member_size)?;
            pos = next_pos;

            let trimmed = raw_name.trim_end();
            if trimmed == "//" {
                gnu_strtab = Some(payload);
                continue;
            }
            if is_symbol_table_name(trimmed) {
                continue;
            }

            if let Some(len_str) = trimmed.strip_prefix("#1/") {
                let name_len = len_str
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| ArchiveError::InvalidExtendedName { offset: header_off })?;
                if name_len > payload.len() {
                    return Err(ArchiveError::BsdNameLengthExceedsSize {
                        offset: header_off,
                        name_len,
                        member_size,
                    });
                }
                let name_bytes = &payload[..name_len];
                let nul_end = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                let name = std::str::from_utf8(&name_bytes[..nul_end])
                    .map_err(|_| ArchiveError::InvalidExtendedName { offset: header_off })?
                    .trim_end()
                    .to_string();
                if name.is_empty() {
                    return Err(ArchiveError::InvalidExtendedName { offset: header_off });
                }
                if is_symbol_table_name(&name) {
                    continue;
                }
                members.push(ArchiveMember {
                    name,
                    data: &payload[name_len..],
                });
                continue;
            }

            let name = if let Some(off_str) = trimmed.strip_prefix('/') {
                let str_off = parse_gnu_strtab_offset(off_str, header_off)?;
                resolve_gnu_extended_name(gnu_strtab, str_off, header_off)?
            } else {
                trimmed.strip_suffix('/').unwrap_or(trimmed).to_string()
            };

            members.push(ArchiveMember {
                name,
                data: payload,
            });
        }

        Ok(Self { members })
    }
}
