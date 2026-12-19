//! Reading the records out of a built binary, without loading or running
//! it, and the scope their list has on its target.
//!
//! [`read_binary`] takes every section named `.cbom` or starting `.cbom.`
//! (ELF, PE), `__DATA,__cbom` (Mach-O) or the custom section `.cbom`
//! (wasm), decodes them (failing closed), and checks the records against
//! each other ([`Cbom`]). ELF, PE and Mach-O section tables are read with
//! the `object` crate's bounded readers; a wasm module's sections by hand
//! (an id, a LEB128 size and a payload, each checked against what is left).
//!
//! The records' total is bounded ([`crate::MAX_RECORDS_BYTES`]),
//! across sections, so a file whose section table names the same bytes
//! many times costs no more than one copy.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use object::{Object as _, ObjectSection as _};

use crate::decode::{Cbom, CbomError, DecodeError, Record, decode_record, decode_section};
pub use crate::target::{Architecture, Lto, ObjectFormat, Scope};
use crate::{MACHO_SECTION, MACHO_SEGMENT, MAGIC, MAX_RECORDS_BYTES, SECTION, SECTION_PREFIX};

/// A records section of a binary, for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SectionSummary {
    /// The section's name (`segment,section` on Mach-O).
    pub name: String,
    /// Its records.
    pub records: usize,
    /// Its use records.
    pub uses: usize,
}

/// The records of one binary.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BinaryCbom {
    /// The binary's format.
    pub format: ObjectFormat,
    /// Its architecture.
    pub architecture: Architecture,
    /// Its records, checked against each other.
    pub cbom: Cbom,
    /// Its records sections, in file order.
    pub sections: Vec<SectionSummary>,
}

impl BinaryCbom {
    /// The scope of the binary's list of uses, given whether it was built
    /// with LTO.
    #[must_use]
    pub fn scope(&self, lto: Lto) -> Scope {
        if self
            .cbom
            .facades
            .iter()
            .any(|h| !h.facade.uses_on_every_entry_point)
        {
            return Scope::Declared;
        }
        match self.format {
            ObjectFormat::MachO => Scope::Linked,
            ObjectFormat::Wasm => Scope::Compiled,
            ObjectFormat::Pe if lto == Lto::On => Scope::Linked,
            ObjectFormat::Pe => Scope::Compiled,
            ObjectFormat::Elf if lto == Lto::On || !self.uses_share_a_section() => Scope::Linked,
            ObjectFormat::Elf => Scope::Compiled,
        }
    }

    /// Whether some use record shares its section with another use (ELF):
    /// it sits in `.cbom`, or its own section holds a second use. Such
    /// records were kept or dropped together, so without LTO the list may
    /// hold uses no linked code refers to.
    fn uses_share_a_section(&self) -> bool {
        self.sections
            .iter()
            .any(|s| s.uses > 1 || (s.uses == 1 && s.name == SECTION))
    }
}

/// Why a binary's records cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadError {
    /// A format whose records this reader does not take apart (what it
    /// is). A universal Mach-O carries one set per architecture: read each
    /// slice.
    Unsupported(&'static str),
    /// The file says it is an ELF, PE, Mach-O or wasm file but does not
    /// parse as one.
    Malformed(String),
    /// A records section whose bytes cannot be read: zero-fill, compressed,
    /// or past the file's end (the section, why).
    Section(String, &'static str),
    /// More than [`crate::MAX_RECORDS_BYTES`] of
    /// records sections.
    TooLarge,
    /// A malformed record (the section).
    Decode(String, DecodeError),
    /// Records that disagree with each other.
    Records(CbomError),
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "crypto-use records: {what} is not read"),
            Self::Malformed(why) => {
                write!(f, "crypto-use records: not a well-formed binary: {why}")
            }
            Self::Section(name, why) => {
                write!(f, "crypto-use records: the section {name} is {why}")
            }
            Self::TooLarge => write!(
                f,
                "crypto-use records: more than {MAX_RECORDS_BYTES} bytes of records sections"
            ),
            Self::Decode(name, e) => write!(f, "crypto-use records: in {name}: {e}"),
            Self::Records(e) => write!(f, "crypto-use records: {e}"),
        }
    }
}

impl core::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(_, e) => Some(e),
            Self::Records(e) => Some(e),
            _ => None,
        }
    }
}

/// The records sections a container holds: (name, bytes).
type Sections<'a> = Vec<(String, &'a [u8])>;

/// The records of `binary` (the whole file's bytes): `None` when it is not
/// an ELF, PE, Mach-O or wasm file (a script, an archive, an image), or is
/// one without records sections.
///
/// # Errors
/// [`ReadError`] for a binary that does not parse, a records section that
/// cannot be read, malformed records, and records that disagree; and for a
/// universal Mach-O, whose slices are read one by one.
pub fn read_binary(binary: &[u8]) -> Result<Option<BinaryCbom>, ReadError> {
    let (format, architecture, sections) = if binary.starts_with(b"\0asm") {
        (
            ObjectFormat::Wasm,
            Architecture::Wasm,
            wasm_sections(binary)?,
        )
    } else {
        match object_sections(binary)? {
            Some(found) => found,
            None => return Ok(None),
        }
    };
    if sections.is_empty() {
        return Ok(None);
    }
    let total = sections
        .iter()
        .try_fold(0usize, |sum, (_, bytes)| sum.checked_add(bytes.len()));
    if total.is_none_or(|total| total > MAX_RECORDS_BYTES) {
        return Err(ReadError::TooLarge);
    }
    let mut records: Vec<Record> = Vec::new();
    let mut summaries = Vec::new();
    for (name, bytes) in sections {
        let found = decode_section(bytes).map_err(|e| ReadError::Decode(name.clone(), e))?;
        summaries.push(SectionSummary {
            uses: found.iter().filter(|r| matches!(r, Record::Use(_))).count(),
            records: found.len(),
            name,
        });
        records.extend(found);
    }
    let cbom = Cbom::from_records(records).map_err(ReadError::Records)?;
    Ok(Some(BinaryCbom {
        format,
        architecture,
        cbom,
        sections: summaries,
    }))
}

/// An ELF, PE or Mach-O file's records sections; `None` for any other
/// format.
fn object_sections(
    binary: &[u8],
) -> Result<Option<(ObjectFormat, Architecture, Sections<'_>)>, ReadError> {
    use object::FileKind;
    let Ok(kind) = FileKind::parse(binary) else {
        return Ok(None);
    };
    let format = match kind {
        FileKind::Elf32 | FileKind::Elf64 => ObjectFormat::Elf,
        FileKind::Pe32 | FileKind::Pe64 => ObjectFormat::Pe,
        FileKind::MachO32 | FileKind::MachO64 => ObjectFormat::MachO,
        FileKind::MachOFat32 | FileKind::MachOFat64 => {
            // The magic is a Java class file's too: only a fat header
            // whose slices are Mach-O files is a universal binary.
            return if is_universal(binary, kind) {
                Err(ReadError::Unsupported(
                    "a universal (multi-architecture) Mach-O",
                ))
            } else {
                Ok(None)
            };
        }
        _ => return Ok(None),
    };
    let file = object::File::parse(binary).map_err(|e| ReadError::Malformed(e.to_string()))?;
    let architecture = match (file.architecture(), file.is_little_endian()) {
        (object::Architecture::I386, _) => Architecture::X86,
        (object::Architecture::X86_64, _) => Architecture::X86_64,
        (object::Architecture::Arm, _) => Architecture::Arm,
        (object::Architecture::Aarch64, _) => Architecture::Aarch64,
        (object::Architecture::PowerPc64, false) => Architecture::PowerPc64,
        (object::Architecture::PowerPc64, true) => Architecture::PowerPc64Le,
        (object::Architecture::S390x, _) => Architecture::S390x,
        (object::Architecture::Riscv64, _) => Architecture::RiscV64,
        _ => Architecture::Other,
    };
    let mut sections = Vec::new();
    for section in file.sections() {
        let name = section
            .name()
            .map_err(|e| ReadError::Malformed(e.to_string()))?;
        let label = if format == ObjectFormat::MachO {
            let segment = section
                .segment_name()
                .map_err(|e| ReadError::Malformed(e.to_string()))?;
            if name != MACHO_SECTION || segment != Some(MACHO_SEGMENT) {
                continue;
            }
            alloc::format!("{MACHO_SEGMENT},{MACHO_SECTION}")
        } else {
            if name != SECTION && !name.starts_with(SECTION_PREFIX) {
                continue;
            }
            name.to_string()
        };
        if matches!(
            section.kind(),
            object::SectionKind::UninitializedData | object::SectionKind::UninitializedTls
        ) {
            return Err(ReadError::Section(label, "zero-fill (it holds no bytes)"));
        }
        let compressed = section
            .compressed_file_range()
            .map_err(|e| ReadError::Malformed(e.to_string()))?;
        if compressed.format != object::CompressionFormat::None {
            return Err(ReadError::Section(label, "compressed"));
        }
        let bytes = section
            .data()
            .map_err(|_| ReadError::Section(label.clone(), "past the end of the file"))?;
        sections.push((label, bytes));
    }
    Ok(Some((format, architecture, sections)))
}

/// Whether `binary`, which starts with a fat Mach-O magic, is a universal
/// binary: a fat header whose every slice is a Mach-O file.
fn is_universal(binary: &[u8], kind: object::FileKind) -> bool {
    use object::read::macho::{FatArch as _, MachOFatFile32, MachOFatFile64};
    let is_macho = |slice: Result<&[u8], object::Error>| {
        slice.is_ok_and(|data| {
            matches!(
                object::FileKind::parse(data),
                Ok(object::FileKind::MachO32 | object::FileKind::MachO64)
            )
        })
    };
    match kind {
        object::FileKind::MachOFat32 => MachOFatFile32::parse(binary).is_ok_and(|fat| {
            !fat.arches().is_empty() && fat.arches().iter().all(|a| is_macho(a.data(binary)))
        }),
        object::FileKind::MachOFat64 => MachOFatFile64::parse(binary).is_ok_and(|fat| {
            !fat.arches().is_empty() && fat.arches().iter().all(|a| is_macho(a.data(binary)))
        }),
        _ => false,
    }
}

/// A LEB128 `u32` at the start of `bytes`, and what follows it.
fn leb128_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let mut value = 0u32;
    for (i, byte) in bytes.iter().take(5).enumerate() {
        let shift = u32::try_from(i).ok()?.checked_mul(7)?;
        let low = u32::from(byte & 0x7f);
        // The fifth byte carries the top four bits only.
        if i == 4 && low > 0x0f {
            return None;
        }
        value |= low.checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((value, bytes.get(i.checked_add(1)?..)?));
        }
    }
    None
}

/// A wasm module's custom sections named `.cbom`.
fn wasm_sections(binary: &[u8]) -> Result<Sections<'_>, ReadError> {
    let malformed = |why: &str| ReadError::Malformed(alloc::format!("wasm: {why}"));
    let rest = binary
        .strip_prefix(b"\0asm")
        .ok_or_else(|| malformed("no magic"))?;
    let (version, mut rest) = rest
        .split_at_checked(4)
        .ok_or_else(|| malformed("no version"))?;
    if version != [1, 0, 0, 0] {
        return Err(ReadError::Unsupported(
            "a WebAssembly component, or a wasm version other than 1,",
        ));
    }
    let mut sections = Vec::new();
    while let [id, tail @ ..] = rest {
        let (size, tail) = leb128_u32(tail).ok_or_else(|| malformed("a bad section size"))?;
        let size = usize::try_from(size).map_err(|_| malformed("a section too large"))?;
        let (payload, after) = tail
            .split_at_checked(size)
            .ok_or_else(|| malformed("a section past the end"))?;
        if *id == 0 {
            let (name_len, contents) =
                leb128_u32(payload).ok_or_else(|| malformed("a bad custom section name"))?;
            let name_len = usize::try_from(name_len)
                .map_err(|_| malformed("a custom section name too long"))?;
            let (name, contents) = contents
                .split_at_checked(name_len)
                .ok_or_else(|| malformed("a custom section name past its section"))?;
            if name == SECTION.as_bytes() {
                sections.push((SECTION.to_string(), contents));
            }
        }
        rest = after;
    }
    Ok(sections)
}

/// How many well-formed records a scan for the magic finds anywhere in
/// `bytes`: a diagnostic for a binary whose section table is gone
/// (`llvm-objcopy --strip-sections`), never a document's source, since
/// only the sections tell a binary's records from those of another binary
/// embedded in it.
#[must_use]
pub fn scan(bytes: &[u8]) -> usize {
    let mut found = 0usize;
    let mut offset = 0usize;
    while let Some(rest) = bytes.get(offset..) {
        let Some(at) = rest.windows(MAGIC.len()).position(|w| w == MAGIC) else {
            break;
        };
        let start = offset.saturating_add(at);
        let step = match bytes.get(start..).map(|r| decode_record(r, start)) {
            Some(Ok((_, len))) => {
                found = found.saturating_add(1);
                len
            }
            _ => 1,
        };
        offset = start.saturating_add(step);
    }
    found
}
