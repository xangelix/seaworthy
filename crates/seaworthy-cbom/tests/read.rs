//! The reader: this test binary's own records, read back from its file on
//! whatever platform runs the test (ELF on Linux, PE on Windows, Mach-O on
//! macOS) and placed there by the crate's macros in a crate that forbids
//! unsafe code; a hand-built wasm module; files that are not binaries; and
//! containers that lie about their sections.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use seaworthy_cbom::decode::KeyRecord;
use seaworthy_cbom::read::{ReadError, read_binary, scan};
use seaworthy_cbom::{
    Algorithm, Architecture, CryptoFunction, CryptoFunctions, Facade, FipsFlags, Header, Key, Lto,
    ObjectFormat, Operation, Primitive, Purpose, Scope, Site, Use, binding, header, site,
    use_record,
};

const SHA256: Algorithm<'static> = Algorithm::new("sha-256", "SHA-256", Primitive::Hash)
    .with_parameter_set("256")
    .with_classical_bits(128)
    .with_quantum_level(2);
const DIGEST: Operation<'static> = Operation::new("digest.sha256", &["sha-256"])
    .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))
    .with_fips(FipsFlags::NONE.with_approved());

// The named form: a facade's typed uses hold the header's reference.
header!(static HEADER = Header::new(
    Facade::new("acme-test-crypto", "1.0.0").with_uses_on_every_entry_point(),
    &[SHA256],
    &[DIGEST],
));

binding!(
    "acme_auth::crypto_uses::OPERATOR_KEY",
    "feature/acme/operator-key"
);

/// A use this test's code refers to: its record is in the binary.
static LIVE: Option<&'static [u8]> = use_record!(
    LIVE_DIGEST,
    Use::new(
        site!(LIVE_DIGEST),
        "acme-test-crypto",
        "digest.sha256",
        Purpose::Test,
        "nothing: a test fixture",
        Key::None,
        "the reader finds this record in the binary that defines it",
    )
);

#[test]
fn the_reader_finds_a_binarys_own_records() {
    // What a facade's entry point does with the use it is passed.
    let reference = std::hint::black_box(&LIVE);
    let header = std::hint::black_box(&HEADER);
    #[cfg(not(target_family = "wasm"))]
    {
        assert_eq!(&reference.unwrap()[..4], b"CBOM");
        assert_eq!(&header.unwrap()[..6], b"CBOM\x01\x01");
    }
    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let binary = read_binary(&exe).unwrap().expect("this binary has records");
    let expected_format = if cfg!(target_os = "windows") {
        ObjectFormat::Pe
    } else if cfg!(target_vendor = "apple") {
        ObjectFormat::MachO
    } else {
        ObjectFormat::Elf
    };
    assert_eq!(binary.format, expected_format);
    if cfg!(target_arch = "x86_64") {
        assert_eq!(binary.architecture, Architecture::X86_64);
    } else if cfg!(target_arch = "aarch64") {
        assert_eq!(binary.architecture, Architecture::Aarch64);
    }
    let cbom = &binary.cbom;
    let header = cbom.facade("acme-test-crypto").expect("the header");
    assert_eq!(header.facade.version, "1.0.0");
    assert_eq!(header.algorithms[0].name, "SHA-256");
    let live = cbom
        .uses
        .iter()
        .find(|u| u.path.ends_with("::LIVE_DIGEST"))
        .expect("the live use");
    assert_eq!(live.purpose.purpose(), Some(Purpose::Test));
    assert_eq!(live.key, KeyRecord::None);
    assert!(live.file.ends_with("read.rs"), "{}", live.file);
    assert_eq!(live.crate_name, "seaworthy-cbom");
    let binding = cbom
        .binding("acme_auth::crypto_uses::OPERATOR_KEY")
        .expect("the binding");
    assert_eq!(binding.key_id, "feature/acme/operator-key");
    // ELF: each use in a section of its own, `.cbom.<crate>.<NAME>`.
    if expected_format == ObjectFormat::Elf {
        assert!(
            binary
                .sections
                .iter()
                .any(|s| s.name == ".cbom.read.LIVE_DIGEST" && s.uses == 1),
            "{:?}",
            binary.sections
        );
    }
    let expected_scope = match expected_format {
        ObjectFormat::Pe => Scope::Compiled,
        _ => Scope::Linked,
    };
    assert_eq!(binary.scope(Lto::Unknown), expected_scope);
    assert_eq!(binary.scope(Lto::On), Scope::Linked);
    // The scan finds the same records without the section table.
    assert!(scan(&exe) >= 4);
}

fn leb(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn custom(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    leb(name.len(), &mut payload);
    payload.extend(name.as_bytes());
    payload.extend(contents);
    let mut section = vec![0u8];
    leb(payload.len(), &mut section);
    section.extend(payload);
    section
}

fn records() -> Vec<u8> {
    let mut bytes = Header::new(
        Facade::new("acme-crypto", "1.0.0").with_uses_on_every_entry_point(),
        &[SHA256],
        &[DIGEST],
    )
    .to_vec()
    .unwrap();
    bytes.extend(
        Use::new(
            Site::new(
                "acme-web",
                "1.0.0",
                "acme_web::crypto_uses::CACHE_KEY",
                "src/crypto_uses.rs",
                3,
                1,
            ),
            "acme-crypto",
            "digest.sha256",
            Purpose::Identifier,
            "cache keys of rendered pages",
            Key::None,
            "names a page by its inputs; a collision would serve the wrong page",
        )
        .to_vec()
        .unwrap(),
    );
    bytes
}

fn module(sections: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    // A type section: one function type, () -> ().
    bytes.extend([1, 4, 1, 0x60, 0, 0]);
    for section in sections {
        bytes.extend(section);
    }
    bytes
}

#[test]
fn the_reader_takes_a_wasm_modules_custom_section() {
    let wasm = module(&[
        custom("producers", b"anything"),
        custom(".cbom", &records()),
        custom(".cbomx", b"not ours"),
    ]);
    let binary = read_binary(&wasm).unwrap().unwrap();
    assert_eq!(binary.format, ObjectFormat::Wasm);
    assert_eq!(binary.architecture, Architecture::Wasm);
    assert_eq!(binary.cbom.uses.len(), 1);
    // No wasm linker collects a custom section: an upper bound, always.
    assert_eq!(binary.scope(Lto::On), Scope::Compiled);
    assert_eq!(scan(&wasm), 4);
    // Two custom sections named `.cbom` (two objects) are both read.
    let twice = module(&[
        custom(".cbom", &records()[..records().len()]),
        custom(".cbom", &[0, 0]),
    ]);
    assert_eq!(read_binary(&twice).unwrap().unwrap().sections.len(), 2);
}

#[test]
fn the_reader_refuses_a_malformed_wasm_module() {
    let good = module(&[custom(".cbom", &records())]);
    // A section past the end.
    let truncated = &good[..good.len() - 1];
    assert!(matches!(
        read_binary(truncated),
        Err(ReadError::Malformed(_))
    ));
    // A size that is not a LEB128 u32.
    let mut long = b"\0asm\x01\0\0\0\0".to_vec();
    long.extend([0xff, 0xff, 0xff, 0xff, 0x7f]);
    assert!(matches!(read_binary(&long), Err(ReadError::Malformed(_))));
    // A custom section whose name runs past it.
    let mut name = b"\0asm\x01\0\0\0".to_vec();
    name.extend([0, 2, 9, b'.']);
    assert!(matches!(read_binary(&name), Err(ReadError::Malformed(_))));
    // A component, not a core module.
    assert!(matches!(
        read_binary(b"\0asm\x0d\0\x01\0"),
        Err(ReadError::Unsupported(_))
    ));
    // Malformed records in the section.
    let bad = module(&[custom(".cbom", b"CBOM\x02\x04\x08\x00")]);
    assert!(matches!(read_binary(&bad), Err(ReadError::Decode(..))));
    // More record bytes than a binary may hold.
    let huge = module(&[custom(
        ".cbom",
        &vec![0u8; seaworthy_cbom::MAX_RECORDS_BYTES + 1],
    )]);
    assert_eq!(read_binary(&huge), Err(ReadError::TooLarge));
}

#[test]
fn files_that_are_not_binaries_have_no_records() {
    for file in [
        &b""[..],
        b"#!/bin/sh\necho hello\n",
        b"\x89PNG\r\n\x1a\n",
        b"!<arch>\n",
        // A Java class file shares the universal Mach-O magic.
        b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x10",
    ] {
        assert_eq!(read_binary(file).unwrap(), None, "{file:?}");
    }
    // A wasm module without the section.
    assert_eq!(read_binary(&module(&[])).unwrap(), None);
}

#[test]
fn an_elf_that_does_not_parse_is_an_error() {
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(64, 0);
    // A section header table past the end.
    elf[0x28..0x30].copy_from_slice(&0xffff_ffffu64.to_le_bytes());
    elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
    elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(read_binary(&elf), Err(ReadError::Malformed(_))));
}
