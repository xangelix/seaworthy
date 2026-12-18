//! `seaworthy-cbom` — crypto-use records: a binary states which
//! cryptography its facades offer, and why each use of it that linked code
//! refers to exists, in bytes a reader takes from the file without running
//! it.
//!
//! A program routes its cryptography through a **facade** crate, whose
//! every cryptographic entry point takes a **use**: a constant, defined
//! once with the facade's macro, saying what the operation is for, what it
//! protects, which key it runs under and why it must exist. This crate is
//! the format those macros write and readers read:
//!
//! - **The vocabulary** ([`Purpose`], [`KeyForm`], [`Primitive`],
//!   [`CryptoFunctions`], [`FipsFlags`], …) and the field [`tag`]s.
//! - **The `const fn` encoder** ([`encode`]): [`Header`] (the facade, its
//!   algorithms and operations), [`Use`] and [`Binding`] become
//!   `[u8; N]` statics at compile time, holding no pointer, so they read
//!   the same on every target with no relocation applied.
//! - **The record macros** ([`use_record!`], [`header!`], [`binding!`],
//!   [`site!`]), which put each record in its target's section. The
//!   section attribute comes from the macro, so a crate with
//!   `#![forbid(unsafe_code)]` can define uses, while a record written by
//!   hand in such a crate is refused.
//! - **The decoder** (`decode`, feature `alloc`): fails closed on anything
//!   but the format, and checks a binary's records against each other.
//! - **The reader** (`read`, feature `read`): the records of an ELF, PE,
//!   Mach-O or wasm file, and the [`Scope`] their list has
//!   on that target.
//! - **The CycloneDX 1.7 mapping** (`cyclonedx`, feature `cyclonedx`).
//!
//! The default build is `#![no_std]` with no dependencies.
//!
//! # The format
//!
//! Little-endian. A section holds records one after another; zero bytes
//! between them are a linker's padding and are skipped, anything else that
//! is not a record's magic is an error. A record is an 8-byte frame (magic
//! `CBOM`, format major `1`, its [`Kind`], its length including the frame,
//! at most 65 535) and fields: a tag (1 byte), a length (2 bytes), a value.
//! A reader skips a tag it does not know and refuses a format major it
//! does not know. The normative description, with every tag, is the
//! crate's README.
//!
//! # Sections
//!
//! | Target | Header and bindings | Uses |
//! | --- | --- | --- |
//! | ELF | `.cbom` | one section per use, `.cbom.<crate>.<NAME>` |
//! | Mach-O | `__DATA,__cbom` | `__DATA,__cbom` |
//! | PE | `.cbom` | `.cbom` |
//! | wasm | the custom section `.cbom` | the custom section `.cbom` |
//!
//! A facade must define its header with `header!`'s named form and hold
//! `&HEADER` in every use (the crate README's rules): some linkers keep a
//! `#[used]` record only when something refers to it.
//!
//! Header and binding records are `#[used]`: they describe the binary. A
//! use's record is kept by the linker exactly when linked code refers to
//! the use's constant (the facade passes it through
//! `core::hint::black_box`), except on wasm, whose custom sections no
//! linker collects: there every record is `#[used]`.

#![no_std]
#![forbid(unsafe_code)]
// Parsers of untrusted input: no indexing that can panic, no arithmetic
// that can overflow. (The const encoder allows both, in its module alone.)
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod encode;
mod macros;
mod model;
mod target;

#[cfg(feature = "cyclonedx")]
pub mod cyclonedx;
#[cfg(feature = "alloc")]
pub mod decode;
#[cfg(feature = "read")]
pub mod read;

pub use encode::{
    Algorithm, Binding, CipherSuite, EncodeError, Facade, Header, Key, Module, Operation, Site, Use,
};
pub use model::{
    CertificateStatus, CertificationLevel, CryptoFunction, CryptoFunctions, FipsFlags, KeyForm,
    Kind, MAX_PROTECTS, MAX_REASON, Mode, Padding, Primitive, ProtocolType, Purpose, tag,
};
pub use target::{Architecture, Lto, ObjectFormat, Scope};

/// A record's magic, its first four bytes.
pub const MAGIC: [u8; 4] = *b"CBOM";
/// The format major this crate writes and reads.
pub const FORMAT_MAJOR: u8 = 1;
/// The longest record, frame included.
pub const MAX_RECORD_LEN: usize = 65_535;
/// The most record bytes a reader takes from one binary, all its sections
/// together: 8 MiB (a binary's records are kilobytes).
pub const MAX_RECORDS_BYTES: usize = 8 << 20;

/// The section holding headers and bindings on ELF and PE, and every
/// record on PE and wasm (a wasm custom section).
pub const SECTION: &str = ".cbom";
/// The prefix of an ELF use's own section: `.cbom.<crate>.<NAME>`.
pub const SECTION_PREFIX: &str = ".cbom.";
/// The Mach-O segment of the records' section.
pub const MACHO_SEGMENT: &str = "__DATA";
/// The Mach-O section holding every record (in [`MACHO_SEGMENT`]).
pub const MACHO_SECTION: &str = "__cbom";

/// A use record's reference, as a facade's typed constant keeps it: the
/// record's bytes where the target can address them, `None` on wasm (a
/// custom section is not in memory).
#[doc(hidden)]
#[must_use]
pub const fn __record_ref(record: &'static [u8]) -> Option<&'static [u8]> {
    if cfg!(target_family = "wasm") {
        None
    } else {
        Some(record)
    }
}

/// Re-exported for the macros' expansions, which must name `core`'s
/// macros by a path the calling crate cannot shadow.
#[doc(hidden)]
pub mod __private {
    pub use core::{column, concat, env, file, line, module_path, stringify};
}
