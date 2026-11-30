use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use crate::archive::ARCHIVE_MAGIC;
use crate::elf::{ElfBinary, ExecSection, SymbolSpan};
use crate::isa::TargetArch;

/// Little-endian 64-bit Mach-O magic (`0xFEEDFACF`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// Big-endian 64-bit Mach-O magic (`0xCFFAEDFE`).
pub const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
/// Little-endian 32-bit Mach-O magic (`0xFEEDFACE`).
pub const MH_MAGIC: u32 = 0xFEED_FACE;
/// Big-endian 32-bit Mach-O magic (`0xCEFAEDFE`).
pub const MH_CIGAM: u32 = 0xCEFA_EDFE;

/// Big-endian Universal/Fat 32-bit header magic (`0xCAFEBABE`).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// Big-endian Universal/Fat 64-bit header magic (`0xCAFEBABF`).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

/// Mach-O CPU architecture 64-bit ABI flag (`CPU_ARCH_ABI64`).
pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
/// Mach-O CPU type for x86-64 (`CPU_TYPE_X86 | CPU_ARCH_ABI64`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// Mach-O CPU type for AArch64 (`CPU_TYPE_ARM | CPU_ARCH_ABI64`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

const MACH_HEADER_64_SIZE: usize = 32;
const LOAD_COMMAND_HEADER_SIZE: usize = 8;
const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const SEGMENT_COMMAND_64_SIZE: usize = 72;
const SECTION_64_SIZE: usize = 80;
const SYMTAB_COMMAND_SIZE: usize = 24;
const NLIST_64_SIZE: usize = 16;

const VM_PROT_EXECUTE: u32 = 0x04;
const SECTION_TYPE_MASK: u32 = 0xFF;
const S_ZEROFILL: u32 = 0x01;
const S_GB_ZEROFILL: u32 = 0x0C;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

const N_STAB: u8 = 0xE0;
const N_TYPE_MASK: u8 = 0x0E;
const N_SECT: u8 = 0x0E;

const FAT_HEADER_SIZE: usize = 8;
const FAT_ARCH_SIZE: usize = 20;
const FAT_ARCH_64_SIZE: usize = 32;
const MAX_FAT_ARCHES: u32 = 64;
const MAX_FAT_ALIGN: u32 = 30;

/// Typed errors returned while parsing Mach-O 64-bit or Universal/Fat binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachOError {
    TooSmall { expected: usize, actual: usize },
    BadMagic,
    Unsupported32Bit,
    UnsupportedEndianness,
    UnsupportedCpuType(u32),
    InvalidLoadCommand(String),
    OutOfBounds(&'static str),
    InvalidFatHeader(String),
    NoSupportedSlices,
}

impl fmt::Display for MachOError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MachOError::TooSmall { expected, actual } => write!(
                f,
                "input too small for Mach-O header (need {expected} bytes, got {actual})"
            ),
            MachOError::BadMagic => write!(f, "file does not start with Mach-O or Fat magic bytes"),
            MachOError::Unsupported32Bit => {
                write!(f, "unsupported 32-bit Mach-O binary (only 64-bit Mach-O supported)")
            }
            MachOError::UnsupportedEndianness => write!(
                f,
                "unsupported big-endian Mach-O binary (only little-endian 64-bit Mach-O supported)"
            ),
            MachOError::UnsupportedCpuType(cpu) => write!(
                f,
                "unsupported Mach-O CPU type 0x{cpu:08x} (only x86_64 / 0x01000007 and arm64 / 0x0100000c supported)"
            ),
            MachOError::InvalidLoadCommand(msg) => {
                write!(f, "invalid Mach-O load command: {msg}")
            }
            MachOError::OutOfBounds(ctx) => {
                write!(f, "Mach-O field points outside file bounds: {ctx}")
            }
            MachOError::InvalidFatHeader(msg) => {
                write!(f, "invalid Universal/Fat Mach-O container: {msg}")
            }
            MachOError::NoSupportedSlices => write!(
                f,
                "Universal/Fat Mach-O binary contains no supported x86_64 or arm64 slices"
            ),
        }
    }
}

impl std::error::Error for MachOError {}

/// One architecture slice inside a Mach-O Universal/Fat container.
#[derive(Debug, Clone)]
pub struct FatSlice<'a> {
    pub cputype: u32,
    pub cpusubtype: u32,
    /// Mapped architecture if this slice is 64-bit x86-64 or AArch64 (`None` for 32-bit/other).
    pub arch: Option<TargetArch>,
    pub offset: u64,
    pub bytes: &'a [u8],
}

/// Parsed view over a Mach-O Universal/Fat binary (`FAT_MAGIC` or `FAT_MAGIC_64`).
#[derive(Debug, Clone)]
pub struct FatBinary<'a> {
    pub slices: Vec<FatSlice<'a>>,
}

#[inline]
fn cpu_type_to_arch(cputype: u32) -> Option<TargetArch> {
    match cputype {
        CPU_TYPE_X86_64 => Some(TargetArch::X86_64),
        CPU_TYPE_ARM64 => Some(TargetArch::AArch64),
        _ => None,
    }
}

fn read_u16_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u16, MachOError> {
    let end = off.checked_add(2).ok_or(MachOError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(MachOError::OutOfBounds(ctx))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u32, MachOError> {
    let end = off.checked_add(4).ok_or(MachOError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(MachOError::OutOfBounds(ctx))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u64, MachOError> {
    let end = off.checked_add(8).ok_or(MachOError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(MachOError::OutOfBounds(ctx))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u32_be(data: &[u8], off: usize, ctx: &'static str) -> Result<u32, MachOError> {
    let end = off.checked_add(4).ok_or(MachOError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(MachOError::OutOfBounds(ctx))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(data: &[u8], off: usize, ctx: &'static str) -> Result<u64, MachOError> {
    let end = off.checked_add(8).ok_or(MachOError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(MachOError::OutOfBounds(ctx))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn slice_range<'a>(
    data: &'a [u8],
    offset: u64,
    size: u64,
    ctx: &'static str,
) -> Result<&'a [u8], MachOError> {
    let start = usize::try_from(offset).map_err(|_| MachOError::OutOfBounds(ctx))?;
    let len = usize::try_from(size).map_err(|_| MachOError::OutOfBounds(ctx))?;
    let end = start.checked_add(len).ok_or(MachOError::OutOfBounds(ctx))?;
    data.get(start..end).ok_or(MachOError::OutOfBounds(ctx))
}

fn read_fixed_name(raw: &[u8]) -> String {
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..nul]).into_owned()
}

fn read_cstr(strtab: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start >= strtab.len() {
        return String::new();
    }
    let tail = &strtab[start..];
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..nul]).into_owned()
}

/// Returns true if `data` starts with little-endian 64-bit Mach-O magic (`MH_MAGIC_64`).
pub fn is_macho64(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == MH_MAGIC_64
}

/// Returns true if `data` begins with any Mach-O magic (64-bit/32-bit, little/big endian).
pub fn is_macho_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    matches!(le, MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC | MH_CIGAM)
}

/// Returns true if `data` begins with big-endian `FAT_MAGIC` (`0xCAFEBABE`) or `FAT_MAGIC_64` (`0xCAFEBABF`).
/// Note: Java `.class` files also start with `0xCAFEBABE`; use `is_validated_fat_binary` or
/// `FatBinary::parse` to disambiguate.
pub fn is_fat_header_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    matches!(be, FAT_MAGIC | FAT_MAGIC_64)
}

fn slice_starts_with_macho_or_ar(slice_prefix: &[u8]) -> bool {
    if slice_prefix.len() >= 8 && &slice_prefix[0..8] == ARCHIVE_MAGIC {
        return true;
    }
    is_macho_magic(slice_prefix)
}

/// Returns true if `data` is a structurally valid Mach-O Universal/Fat container
/// (disambiguating `0xCAFEBABE` cleanly from Java `.class` files).
pub fn is_validated_fat_binary(data: &[u8]) -> bool {
    FatBinary::parse(data).is_ok()
}

/// Sniffs an open file whose initial bytes were already read into `header` to check whether
/// it is an auditable 64-bit Mach-O (x86-64/ARM64) or validated Universal/Fat binary.
///
/// Cleanly rejects Java `.class` files sharing the `0xCAFEBABE` magic without reading the
/// whole file into memory.
pub(crate) fn sniff_macho_or_fat_file(file: &mut File, header: &[u8]) -> std::io::Result<bool> {
    if header.len() < 8 {
        return Ok(false);
    }

    // 1. Standalone 64-bit little-endian Mach-O
    let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic_le == MH_MAGIC_64 {
        let cputype = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        return Ok(cpu_type_to_arch(cputype).is_some());
    }

    // 2. Potential Universal/Fat Mach-O (disambiguate 0xCAFEBABE from Java .class files)
    let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if !matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64) {
        return Ok(false);
    }
    let nfat_arch = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if nfat_arch == 0 || nfat_arch > MAX_FAT_ARCHES {
        return Ok(false);
    }

    let is_fat64 = magic_be == FAT_MAGIC_64;
    let entry_size = if is_fat64 {
        FAT_ARCH_64_SIZE
    } else {
        FAT_ARCH_SIZE
    };
    let table_len = match (nfat_arch as usize).checked_mul(entry_size) {
        Some(n) => n,
        None => return Ok(false),
    };
    let table_end = match FAT_HEADER_SIZE.checked_add(table_len) {
        Some(n) => n as u64,
        None => return Ok(false),
    };
    let file_len = file.metadata()?.len();
    if table_end > file_len {
        return Ok(false);
    }

    file.seek(SeekFrom::Start(FAT_HEADER_SIZE as u64))?;
    let mut table = vec![0u8; table_len];
    if file.read_exact(&mut table).is_err() {
        return Ok(false);
    }

    let mut has_auditable_slice = false;
    for i in 0..(nfat_arch as usize) {
        let base = i * entry_size;
        let cputype = u32::from_be_bytes([
            table[base],
            table[base + 1],
            table[base + 2],
            table[base + 3],
        ]);
        let (offset, size, align) = if is_fat64 {
            let off = u64::from_be_bytes([
                table[base + 8],
                table[base + 9],
                table[base + 10],
                table[base + 11],
                table[base + 12],
                table[base + 13],
                table[base + 14],
                table[base + 15],
            ]);
            let sz = u64::from_be_bytes([
                table[base + 16],
                table[base + 17],
                table[base + 18],
                table[base + 19],
                table[base + 20],
                table[base + 21],
                table[base + 22],
                table[base + 23],
            ]);
            let al = u32::from_be_bytes([
                table[base + 24],
                table[base + 25],
                table[base + 26],
                table[base + 27],
            ]);
            (off, sz, al)
        } else {
            let off = u32::from_be_bytes([
                table[base + 8],
                table[base + 9],
                table[base + 10],
                table[base + 11],
            ]) as u64;
            let sz = u32::from_be_bytes([
                table[base + 12],
                table[base + 13],
                table[base + 14],
                table[base + 15],
            ]) as u64;
            let al = u32::from_be_bytes([
                table[base + 16],
                table[base + 17],
                table[base + 18],
                table[base + 19],
            ]);
            (off, sz, al)
        };

        if offset < table_end || size < 4 || align > MAX_FAT_ALIGN {
            return Ok(false);
        }
        let end = match offset.checked_add(size) {
            Some(e) if e <= file_len => e,
            _ => return Ok(false),
        };
        let _ = end;

        file.seek(SeekFrom::Start(offset))?;
        let mut probe = [0u8; 8];
        let to_read = (size as usize).min(probe.len());
        if file.read_exact(&mut probe[..to_read]).is_err() {
            return Ok(false);
        }
        if !slice_starts_with_macho_or_ar(&probe[..to_read]) {
            return Ok(false);
        }
        if cpu_type_to_arch(cputype).is_some()
            && ((to_read >= 8 && &probe[0..8] == ARCHIVE_MAGIC)
                || (to_read >= 4
                    && u32::from_le_bytes([probe[0], probe[1], probe[2], probe[3]]) == MH_MAGIC_64))
        {
            has_auditable_slice = true;
        }
    }

    Ok(has_auditable_slice)
}

impl<'a> FatBinary<'a> {
    /// Parses a Mach-O Universal/Fat container (`FAT_MAGIC` or `FAT_MAGIC_64`), verifying
    /// `nfat_arch`, slice bounds, alignment, and inner Mach-O/archive magic to disambiguate
    /// `0xCAFEBABE` from Java `.class` files.
    pub fn parse(data: &'a [u8]) -> Result<Self, MachOError> {
        if data.len() < FAT_HEADER_SIZE {
            return Err(MachOError::TooSmall {
                expected: FAT_HEADER_SIZE,
                actual: data.len(),
            });
        }
        let magic_be = read_u32_be(data, 0, "fat_header.magic")?;
        let is_fat64 = match magic_be {
            FAT_MAGIC => false,
            FAT_MAGIC_64 => true,
            _ => return Err(MachOError::BadMagic),
        };
        let nfat_arch = read_u32_be(data, 4, "fat_header.nfat_arch")?;
        if nfat_arch == 0 || nfat_arch > MAX_FAT_ARCHES {
            return Err(MachOError::InvalidFatHeader(format!(
                "nfat_arch ({nfat_arch}) out of valid range 1..={MAX_FAT_ARCHES}"
            )));
        }

        let entry_size = if is_fat64 {
            FAT_ARCH_64_SIZE
        } else {
            FAT_ARCH_SIZE
        };
        let table_bytes = (nfat_arch as usize)
            .checked_mul(entry_size)
            .ok_or(MachOError::OutOfBounds("fat_arch table size"))?;
        let table_end = FAT_HEADER_SIZE
            .checked_add(table_bytes)
            .ok_or(MachOError::OutOfBounds("fat_arch table end"))?;
        if table_end > data.len() {
            return Err(MachOError::InvalidFatHeader(format!(
                "fat_arch table requires {table_end} bytes but file is {} bytes",
                data.len()
            )));
        }

        let mut slices = Vec::with_capacity(nfat_arch as usize);
        for i in 0..(nfat_arch as usize) {
            let base = FAT_HEADER_SIZE + i * entry_size;
            let cputype = read_u32_be(data, base, "fat_arch.cputype")?;
            let cpusubtype = read_u32_be(data, base + 4, "fat_arch.cpusubtype")?;
            let (offset, size, align) = if is_fat64 {
                (
                    read_u64_be(data, base + 8, "fat_arch_64.offset")?,
                    read_u64_be(data, base + 16, "fat_arch_64.size")?,
                    read_u32_be(data, base + 24, "fat_arch_64.align")?,
                )
            } else {
                (
                    u64::from(read_u32_be(data, base + 8, "fat_arch.offset")?),
                    u64::from(read_u32_be(data, base + 12, "fat_arch.size")?),
                    read_u32_be(data, base + 16, "fat_arch.align")?,
                )
            };

            if offset < table_end as u64 {
                return Err(MachOError::InvalidFatHeader(format!(
                    "slice {i} offset 0x{offset:x} overlaps fat header table"
                )));
            }
            if size < 4 {
                return Err(MachOError::InvalidFatHeader(format!(
                    "slice {i} size ({size}) too small"
                )));
            }
            if align > MAX_FAT_ALIGN {
                return Err(MachOError::InvalidFatHeader(format!(
                    "slice {i} align ({align}) exceeds maximum {MAX_FAT_ALIGN}"
                )));
            }
            let slice_bytes = slice_range(data, offset, size, "fat slice payload")?;
            if !slice_starts_with_macho_or_ar(slice_bytes) {
                return Err(MachOError::InvalidFatHeader(format!(
                    "slice {i} at 0x{offset:x} does not begin with Mach-O or archive magic"
                )));
            }
            slices.push(FatSlice {
                cputype,
                cpusubtype,
                arch: cpu_type_to_arch(cputype),
                offset,
                bytes: slice_bytes,
            });
        }

        Ok(FatBinary { slices })
    }
}

/// Parses a little-endian 64-bit Mach-O binary (`MH_MAGIC_64`) for x86-64 or AArch64 into
/// the common `ElfBinary<'_>` section and symbol representation consumed by `analyzer`.
pub fn parse_macho64(data: &[u8]) -> Result<ElfBinary<'_>, MachOError> {
    if data.len() < MACH_HEADER_64_SIZE {
        return Err(MachOError::TooSmall {
            expected: MACH_HEADER_64_SIZE,
            actual: data.len(),
        });
    }

    let magic = read_u32_le(data, 0, "mach_header_64.magic")?;
    match magic {
        MH_MAGIC_64 => {}
        MH_CIGAM_64 | MH_CIGAM => return Err(MachOError::UnsupportedEndianness),
        MH_MAGIC => return Err(MachOError::Unsupported32Bit),
        _ => return Err(MachOError::BadMagic),
    }

    let cputype = read_u32_le(data, 4, "mach_header_64.cputype")?;
    let arch = cpu_type_to_arch(cputype).ok_or(MachOError::UnsupportedCpuType(cputype))?;
    let _cpusubtype = read_u32_le(data, 8, "mach_header_64.cpusubtype")? & 0x00FF_FFFF;
    let filetype = read_u32_le(data, 12, "mach_header_64.filetype")?;
    let ncmds = read_u32_le(data, 16, "mach_header_64.ncmds")?;
    let sizeofcmds = read_u32_le(data, 20, "mach_header_64.sizeofcmds")?;

    let cmds_end = MACH_HEADER_64_SIZE
        .checked_add(sizeofcmds as usize)
        .ok_or(MachOError::OutOfBounds("sizeofcmds"))?;
    if cmds_end > data.len() {
        return Err(MachOError::OutOfBounds("load commands table"));
    }

    let mut exec_sections: Vec<ExecSection<'_>> = Vec::new();
    let mut exec_sec_bounds: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    let mut symtabs: Vec<(u32, u32, u32, u32)> = Vec::new();

    let mut cmd_off = MACH_HEADER_64_SIZE;
    let mut global_sec_ordinal = 0u32;

    for cmd_idx in 0..ncmds {
        if cmd_off.checked_add(LOAD_COMMAND_HEADER_SIZE) > Some(cmds_end) {
            return Err(MachOError::InvalidLoadCommand(format!(
                "load command {cmd_idx} truncated before header"
            )));
        }
        let cmd = read_u32_le(data, cmd_off, "load_command.cmd")?;
        let cmdsize = read_u32_le(data, cmd_off + 4, "load_command.cmdsize")? as usize;
        if cmdsize < LOAD_COMMAND_HEADER_SIZE {
            return Err(MachOError::InvalidLoadCommand(format!(
                "load command {cmd_idx} cmdsize ({cmdsize}) smaller than {LOAD_COMMAND_HEADER_SIZE}"
            )));
        }
        let next_off = cmd_off
            .checked_add(cmdsize)
            .ok_or(MachOError::OutOfBounds("load_command.cmdsize"))?;
        if next_off > cmds_end {
            return Err(MachOError::InvalidLoadCommand(format!(
                "load command {cmd_idx} extends past sizeofcmds"
            )));
        }

        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < SEGMENT_COMMAND_64_SIZE {
                    return Err(MachOError::InvalidLoadCommand(format!(
                        "LC_SEGMENT_64 cmdsize ({cmdsize}) smaller than {SEGMENT_COMMAND_64_SIZE}"
                    )));
                }
                let seg_name_hdr = read_fixed_name(&data[cmd_off + 8..cmd_off + 24]);
                let initprot = read_u32_le(data, cmd_off + 60, "segment_command_64.initprot")?;
                let nsects = read_u32_le(data, cmd_off + 64, "segment_command_64.nsects")? as usize;

                let sects_bytes = nsects
                    .checked_mul(SECTION_64_SIZE)
                    .ok_or(MachOError::OutOfBounds("section_64 table size"))?;
                let required_size = SEGMENT_COMMAND_64_SIZE
                    .checked_add(sects_bytes)
                    .ok_or(MachOError::OutOfBounds("LC_SEGMENT_64 size"))?;
                if required_size > cmdsize {
                    return Err(MachOError::InvalidLoadCommand(format!(
                        "LC_SEGMENT_64 declares {nsects} sections requiring {required_size} bytes, cmdsize is {cmdsize}"
                    )));
                }

                for s_idx in 0..nsects {
                    global_sec_ordinal = global_sec_ordinal
                        .checked_add(1)
                        .ok_or(MachOError::OutOfBounds("section ordinal overflow"))?;
                    let s_off = cmd_off + SEGMENT_COMMAND_64_SIZE + s_idx * SECTION_64_SIZE;
                    let sectname = read_fixed_name(&data[s_off..s_off + 16]);
                    let segname = read_fixed_name(&data[s_off + 16..s_off + 32]);
                    let addr = read_u64_le(data, s_off + 32, "section_64.addr")?;
                    let size = read_u64_le(data, s_off + 40, "section_64.size")?;
                    let file_off = read_u32_le(data, s_off + 48, "section_64.offset")?;
                    let flags = read_u32_le(data, s_off + 64, "section_64.flags")?;

                    let sec_type = flags & SECTION_TYPE_MASK;
                    let is_zerofill = matches!(
                        sec_type,
                        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
                    );
                    let has_insn_attr =
                        (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
                    let is_exec_text_fallback =
                        (initprot & VM_PROT_EXECUTE) != 0 && sectname == "__text" && file_off > 0;

                    if size > 0 && !is_zerofill && (has_insn_attr || is_exec_text_fallback) {
                        let bytes =
                            slice_range(data, u64::from(file_off), size, "Mach-O section bytes")?;
                        let effective_seg = if !segname.is_empty() {
                            segname
                        } else {
                            seg_name_hdr.clone()
                        };
                        let name = match (effective_seg.is_empty(), sectname.is_empty()) {
                            (false, false) => format!("{effective_seg},{sectname}"),
                            (true, false) => sectname,
                            (false, true) => format!("{effective_seg},<exec@0x{addr:x}>"),
                            (true, true) => format!("<exec@0x{addr:x}>"),
                        };
                        exec_sec_bounds
                            .insert(global_sec_ordinal, (addr, addr.saturating_add(size)));
                        exec_sections.push(ExecSection {
                            index: global_sec_ordinal,
                            name,
                            vaddr: addr,
                            offset: u64::from(file_off),
                            bytes,
                        });
                    }
                }
            }
            LC_SYMTAB => {
                if cmdsize < SYMTAB_COMMAND_SIZE {
                    return Err(MachOError::InvalidLoadCommand(format!(
                        "LC_SYMTAB cmdsize ({cmdsize}) smaller than {SYMTAB_COMMAND_SIZE}"
                    )));
                }
                let symoff = read_u32_le(data, cmd_off + 8, "symtab_command.symoff")?;
                let nsyms = read_u32_le(data, cmd_off + 12, "symtab_command.nsyms")?;
                let stroff = read_u32_le(data, cmd_off + 16, "symtab_command.stroff")?;
                let strsize = read_u32_le(data, cmd_off + 20, "symtab_command.strsize")?;
                symtabs.push((symoff, nsyms, stroff, strsize));
            }
            _ => {}
        }

        cmd_off = next_off;
    }

    // Parse LC_SYMTAB nlist_64 entries for executable sections and synthesize non-overlapping spans.
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    for (symoff, nsyms, stroff, strsize) in symtabs {
        if nsyms == 0 {
            continue;
        }
        let sym_total = (nsyms as u64)
            .checked_mul(NLIST_64_SIZE as u64)
            .ok_or(MachOError::OutOfBounds("LC_SYMTAB nsyms size"))?;
        let sym_bytes = slice_range(data, u64::from(symoff), sym_total, "LC_SYMTAB nlist_64")?;
        let strtab = if strsize > 0 {
            slice_range(
                data,
                u64::from(stroff),
                u64::from(strsize),
                "LC_SYMTAB strtab",
            )?
        } else {
            &[]
        };

        for idx in 0..(nsyms as usize) {
            let base = idx * NLIST_64_SIZE;
            let n_type = sym_bytes[base + 4];
            if (n_type & N_STAB) != 0 || (n_type & N_TYPE_MASK) != N_SECT {
                continue;
            }
            let n_sect = u32::from(sym_bytes[base + 5]);
            let Some(&(sec_start, sec_end)) = exec_sec_bounds.get(&n_sect) else {
                continue;
            };
            let _n_desc = read_u16_le(sym_bytes, base + 6, "nlist_64.n_desc")?;
            let n_value = read_u64_le(sym_bytes, base + 8, "nlist_64.n_value")?;
            if n_value < sec_start || n_value >= sec_end {
                continue;
            }
            let n_strx = read_u32_le(sym_bytes, base, "nlist_64.n_strx")?;
            let name = read_cstr(strtab, n_strx);
            if name.is_empty() {
                continue;
            }
            symbols.push(SymbolSpan {
                name,
                section_index: n_sect,
                addr: n_value,
                size: 0,
                is_ifunc: false,
            });
        }
    }

    // Sort by (section_index, addr), deduplicate co-located aliases, and compute non-overlapping spans
    // bounded by the next symbol address or the executable section end.
    symbols.sort_by(|a, b| {
        a.section_index
            .cmp(&b.section_index)
            .then_with(|| a.addr.cmp(&b.addr))
    });
    symbols.dedup_by(|later, kept| {
        later.section_index == kept.section_index && later.addr == kept.addr
    });

    for i in 0..symbols.len() {
        let sec_idx = symbols[i].section_index;
        let addr = symbols[i].addr;
        let sec_end = exec_sec_bounds
            .get(&sec_idx)
            .map(|&(_, end)| end)
            .unwrap_or(addr);
        let next_addr = symbols
            .get(i + 1)
            .filter(|next| next.section_index == sec_idx)
            .map(|next| next.addr)
            .unwrap_or(sec_end);
        symbols[i].size = next_addr.min(sec_end).saturating_sub(addr);
    }

    Ok(ElfBinary {
        arch,
        elf_type: filetype as u16,
        entry_point: 0,
        exec_sections,
        symbols,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_macho64(
        cputype: u32,
        text: &[u8],
        symbols: &[(&str, u64)],
        sec_flags: u32,
    ) -> Vec<u8> {
        let vmaddr: u64 = 0x1_0000_1000;
        let seg_cmd_size = (SEGMENT_COMMAND_64_SIZE + SECTION_64_SIZE) as u32;
        let sym_cmd_size = SYMTAB_COMMAND_SIZE as u32;
        let sizeofcmds = seg_cmd_size + sym_cmd_size;
        let text_off = (MACH_HEADER_64_SIZE as u32 + sizeofcmds + 15) & !15;

        let mut strtab = vec![0u8];
        let mut sym_offsets = Vec::new();
        for &(name, _) in symbols {
            sym_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }

        let mut buf = vec![0u8; text_off as usize];
        buf.extend_from_slice(text);
        while buf.len() % 8 != 0 {
            buf.push(0);
        }
        let symoff = buf.len() as u32;
        for (i, &(_, rel_off)) in symbols.iter().enumerate() {
            let mut nlist = [0u8; NLIST_64_SIZE];
            nlist[0..4].copy_from_slice(&sym_offsets[i].to_le_bytes());
            nlist[4] = N_SECT | 0x01; // N_SECT | N_EXT
            nlist[5] = 1; // 1-based section 1 (__text)
            nlist[8..16].copy_from_slice(&(vmaddr + rel_off).to_le_bytes());
            buf.extend_from_slice(&nlist);
        }
        let stroff = buf.len() as u32;
        buf.extend_from_slice(&strtab);

        // Write mach_header_64
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // Write LC_SEGMENT_64 (__TEXT) + 1 section (__text)
        let seg = MACH_HEADER_64_SIZE;
        buf[seg..seg + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[seg + 4..seg + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
        buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
        buf[seg + 24..seg + 32].copy_from_slice(&vmaddr.to_le_bytes());
        buf[seg + 32..seg + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        buf[seg + 40..seg + 48].copy_from_slice(&(u64::from(text_off)).to_le_bytes());
        buf[seg + 48..seg + 56].copy_from_slice(&(text.len() as u64).to_le_bytes());
        buf[seg + 56..seg + 60].copy_from_slice(&7u32.to_le_bytes());
        buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes()); // R | X
        buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1

        let sec = seg + SEGMENT_COMMAND_64_SIZE;
        buf[sec..sec + 6].copy_from_slice(b"__text");
        buf[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
        buf[sec + 32..sec + 40].copy_from_slice(&vmaddr.to_le_bytes());
        buf[sec + 40..sec + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
        buf[sec + 48..sec + 52].copy_from_slice(&text_off.to_le_bytes());
        buf[sec + 64..sec + 68].copy_from_slice(&sec_flags.to_le_bytes());

        // Write LC_SYMTAB
        let sym = seg + seg_cmd_size as usize;
        buf[sym..sym + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        buf[sym + 4..sym + 8].copy_from_slice(&sym_cmd_size.to_le_bytes());
        buf[sym + 8..sym + 12].copy_from_slice(&symoff.to_le_bytes());
        buf[sym + 12..sym + 16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
        buf[sym + 16..sym + 20].copy_from_slice(&stroff.to_le_bytes());
        buf[sym + 20..sym + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());

        buf
    }

    fn build_test_fat(slices: &[(u32, &[u8])], fat64: bool) -> Vec<u8> {
        let entry_size = if fat64 {
            FAT_ARCH_64_SIZE
        } else {
            FAT_ARCH_SIZE
        };
        let header_end = FAT_HEADER_SIZE + slices.len() * entry_size;
        let mut out = vec![0u8; header_end];
        let magic = if fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
        out[0..4].copy_from_slice(&magic.to_be_bytes());
        out[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());

        for (i, &(cputype, payload)) in slices.iter().enumerate() {
            while out.len() % 16 != 0 {
                out.push(0);
            }
            let off = out.len() as u64;
            out.extend_from_slice(payload);
            let base = FAT_HEADER_SIZE + i * entry_size;
            out[base..base + 4].copy_from_slice(&cputype.to_be_bytes());
            out[base + 4..base + 8].copy_from_slice(&0u32.to_be_bytes());
            if fat64 {
                out[base + 8..base + 16].copy_from_slice(&off.to_be_bytes());
                out[base + 16..base + 24].copy_from_slice(&(payload.len() as u64).to_be_bytes());
                out[base + 24..base + 28].copy_from_slice(&4u32.to_be_bytes());
            } else {
                out[base + 8..base + 12].copy_from_slice(&(off as u32).to_be_bytes());
                out[base + 12..base + 16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                out[base + 16..base + 20].copy_from_slice(&4u32.to_be_bytes());
            }
        }
        out
    }

    #[test]
    fn parses_x86_64_and_arm64_macho64_with_symtab_spans() {
        let x86_bytes = build_test_macho64(
            CPU_TYPE_X86_64,
            &[0x90, 0xC3, 0xC5, 0xF4, 0x58, 0xC2, 0xC3],
            &[("_second", 2), ("_first", 0)],
            S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        );
        assert!(is_macho64(&x86_bytes));
        let parsed = parse_macho64(&x86_bytes).expect("parse x86-64 Mach-O");
        assert_eq!(parsed.arch, TargetArch::X86_64);
        assert_eq!(parsed.exec_sections.len(), 1);
        assert_eq!(parsed.exec_sections[0].name, "__TEXT,__text");
        assert_eq!(parsed.symbols.len(), 2);
        assert_eq!(parsed.symbols[0].name, "_first");
        assert_eq!(parsed.symbols[0].size, 2);
        assert_eq!(parsed.symbols[1].name, "_second");
        assert_eq!(parsed.symbols[1].size, 5);

        let arm_bytes = build_test_macho64(
            CPU_TYPE_ARM64,
            &[0x1F, 0x24, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6],
            &[("_entry", 0)],
            0, // relies on initprot VM_PROT_EXECUTE + __text fallback
        );
        let parsed_arm = parse_macho64(&arm_bytes).expect("parse arm64 Mach-O");
        assert_eq!(parsed_arm.arch, TargetArch::AArch64);
        assert_eq!(parsed_arm.exec_sections.len(), 1);
        assert_eq!(parsed_arm.symbols[0].name, "_entry");
        assert_eq!(parsed_arm.symbols[0].size, 8);
    }

    #[test]
    fn parses_fat32_and_fat64_and_rejects_java_class_files() {
        let x86 = build_test_macho64(
            CPU_TYPE_X86_64,
            &[0x90, 0xC3],
            &[("_main", 0)],
            S_ATTR_PURE_INSTRUCTIONS,
        );
        let arm = build_test_macho64(
            CPU_TYPE_ARM64,
            &[0xC0, 0x03, 0x5F, 0xD6],
            &[("_main", 0)],
            S_ATTR_PURE_INSTRUCTIONS,
        );

        for fat64 in [false, true] {
            let fat_bytes =
                build_test_fat(&[(CPU_TYPE_X86_64, &x86), (CPU_TYPE_ARM64, &arm)], fat64);
            assert!(is_validated_fat_binary(&fat_bytes));
            let parsed = FatBinary::parse(&fat_bytes).expect("parse fat binary");
            assert_eq!(parsed.slices.len(), 2);
            assert_eq!(parsed.slices[0].arch, Some(TargetArch::X86_64));
            assert_eq!(parsed.slices[1].arch, Some(TargetArch::AArch64));
        }

        // Java .class files for Java 8 (major 52), Java 17 (major 61), and Java 21 (major 65)
        for major in [45u16, 52, 61, 65] {
            let mut class_file = vec![0u8; 2048];
            class_file[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
            class_file[4..6].copy_from_slice(&0u16.to_be_bytes());
            class_file[6..8].copy_from_slice(&major.to_be_bytes());
            // Typical Java constant pool header
            class_file[8..10].copy_from_slice(&15u16.to_be_bytes());
            class_file[10] = 10; // CONSTANT_Methodref
            assert!(
                !is_validated_fat_binary(&class_file),
                "Java major {major} .class falsely identified as Fat Mach-O"
            );
            assert!(FatBinary::parse(&class_file).is_err());
        }
    }

    #[test]
    fn rejects_32bit_big_endian_and_unsupported_cpu_macho_cleanly() {
        let mut mh32 = [0u8; 32];
        mh32[0..4].copy_from_slice(&MH_MAGIC.to_le_bytes());
        assert_eq!(
            parse_macho64(&mh32).unwrap_err(),
            MachOError::Unsupported32Bit
        );

        let mut mh_be = [0u8; 32];
        mh_be[0..4].copy_from_slice(&MH_CIGAM_64.to_le_bytes());
        assert_eq!(
            parse_macho64(&mh_be).unwrap_err(),
            MachOError::UnsupportedEndianness
        );

        let mut ppc = [0u8; 32];
        ppc[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        ppc[4..8].copy_from_slice(&0x0100_0012u32.to_le_bytes()); // CPU_TYPE_POWERPC64
        assert_eq!(
            parse_macho64(&ppc).unwrap_err(),
            MachOError::UnsupportedCpuType(0x0100_0012)
        );
    }
}
