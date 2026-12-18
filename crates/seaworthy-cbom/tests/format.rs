//! The record format: golden bytes (from an independent frame-and-field
//! writer and one literal vector), round trips through the decoder, the
//! encoder's refusals, the decoder's fail-closed refusals, and the checks
//! of a binary's records against each other.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use seaworthy_cbom::decode::{
    Cbom, CbomError, DecodeErrorKind, KeyRecord, Record, decode_record, decode_section,
};
use seaworthy_cbom::{
    Algorithm, Binding, CertificateStatus, CertificationLevel, CipherSuite, CryptoFunction,
    CryptoFunctions, Facade, FipsFlags, Header, Key, Kind, Mode, Module, Operation, Primitive,
    ProtocolType, Purpose, Site, Use, tag,
};

/// A record from its kind and fields, written independently of the
/// encoder: the frame, then each field's tag, little-endian length and
/// value.
fn record(kind: u8, fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (field_tag, value) in fields {
        body.push(*field_tag);
        body.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
        body.extend(*value);
    }
    let mut out = b"CBOM".to_vec();
    out.push(1);
    out.push(kind);
    out.extend(u16::try_from(8 + body.len()).unwrap().to_le_bytes());
    out.extend(body);
    out
}

const SITE: Site<'static> = Site::new(
    "acme-server",
    "1.4.0",
    "acme_server::crypto_uses::SESSION_TOKEN_MAC",
    "src/crypto_uses.rs",
    7,
    1,
);

const SESSION_TOKEN_MAC: Use<'static> = Use::new(
    SITE,
    "acme-crypto",
    "hmac.sha256",
    Purpose::Integrity,
    "session tokens",
    Key::Inventory("feature/acme/session-signing"),
    "binds a session to its user; a forged token would be a login",
);

// Built in const items, as a facade's macro builds them.
const LEN: usize = SESSION_TOKEN_MAC.encoded_len();
static RECORD: [u8; LEN] = SESSION_TOKEN_MAC.encode::<LEN>();

fn header() -> Header<'static> {
    const SHA256: Algorithm<'static> = Algorithm::new("sha-256", "SHA-256", Primitive::Hash)
        .with_parameter_set("256")
        .with_oid("2.16.840.1.101.3.4.2.1")
        .with_classical_bits(128)
        .with_quantum_level(2);
    const HMAC: Algorithm<'static> = Algorithm::new("hmac-sha256", "HMAC-SHA-256", Primitive::Mac)
        .with_parameter_set("256")
        .with_oid("1.2.840.113549.2.9")
        .with_classical_bits(256)
        .with_quantum_level(5);
    const AES: Algorithm<'static> = Algorithm::new("aes-256-gcm", "AES-256-GCM", Primitive::Ae)
        .with_parameter_set("256")
        .with_mode(Mode::Gcm)
        .with_oid("2.16.840.1.101.3.4.1.46")
        .with_classical_bits(256)
        .with_quantum_level(5);
    const X25519MLKEM768: Algorithm<'static> =
        Algorithm::new("x25519mlkem768", "X25519MLKEM768", Primitive::KeyAgree);
    const TLS: Algorithm<'static> = Algorithm::protocol("tls", "TLS", ProtocolType::Tls)
        .with_versions(&["1.3"])
        .with_cipher_suites(&[CipherSuite::new(
            "TLS_AES_256_GCM_SHA384",
            "0x13,0x02",
            &["aes-256-gcm", "sha-256"],
        )])
        .with_groups(&["x25519mlkem768"])
        .with_signature_algorithms(&["ecdsa_secp256r1_sha256"]);
    const OPERATIONS: &[Operation<'static>] = &[
        Operation::new("hmac.sha256", &["hmac-sha256"])
            .with_functions(CryptoFunctions::of(&[CryptoFunction::Tag]))
            .with_fips(FipsFlags::NONE.with_approved())
            .with_condition("keys of at least 112 bits"),
        Operation::new("aead.aes256gcm", &["aes-256-gcm"])
            .with_functions(CryptoFunctions::of(&[
                CryptoFunction::Keygen,
                CryptoFunction::Encrypt,
                CryptoFunction::Decrypt,
            ]))
            .with_fips(FipsFlags::NONE.with_approved()),
        Operation::new("digest.sha256", &["sha-256"])
            .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))
            .with_fips(FipsFlags::NONE.with_approved()),
        Operation::new("tls.client", &["tls"]).with_fips(FipsFlags::NONE.with_approved()),
    ];
    Header::new(
        Facade::new("acme-crypto", "0.4.1")
            .with_features(&["fips"])
            .with_backend("aws-lc-rs", "1.19.0")
            .with_backend_library("AWS-LC")
            .with_module(
                Module::new("AWS-LC FIPS", "4.2.0")
                    .with_fips_build(true)
                    .with_certificate(CertificateStatus::InProcess)
                    .with_certificate_date("2026-12-18")
                    .with_certificate_url("https://example.com/modules")
                    .with_symbol_prefix("aws_lc_fips_0_14_4_"),
            )
            .with_uses_on_every_entry_point(),
        &[SHA256, HMAC, AES, X25519MLKEM768, TLS],
        OPERATIONS,
    )
}

#[test]
fn a_use_record_is_its_fields_in_tag_order() {
    let expected = record(
        4,
        &[
            (tag::FACADE, b"acme-crypto"),
            (tag::OPERATION, b"hmac.sha256"),
            (tag::CRATE, b"acme-server"),
            (tag::CRATE_VERSION, b"1.4.0"),
            (tag::PATH, b"acme_server::crypto_uses::SESSION_TOKEN_MAC"),
            (tag::PURPOSE, &[1]),
            (tag::PURPOSE_NAME, b"integrity"),
            (tag::PROTECTS, b"session tokens"),
            (tag::KEY_FORM, &[2]),
            (tag::KEY, b"feature/acme/session-signing"),
            (
                tag::REASON,
                b"binds a session to its user; a forged token would be a login",
            ),
            (tag::FILE, b"src/crypto_uses.rs"),
            (tag::LINE, &7u32.to_le_bytes()),
            (tag::COLUMN, &1u32.to_le_bytes()),
        ],
    );
    assert_eq!(RECORD.as_slice(), expected.as_slice());
    assert_eq!(SESSION_TOKEN_MAC.to_vec().unwrap(), expected);
}

/// The smallest use there is, byte for byte: a fixed vector, so a change
/// of the format shows here first.
#[test]
fn a_minimal_use_record_has_these_exact_bytes() {
    const MINIMAL: Use<'static> = Use::new(
        Site::new("a", "1", "a::U", "f", 2, 3),
        "c",
        "o",
        Purpose::Identifier,
        "p",
        Key::None,
        "r",
    );
    let golden: &[u8] = &[
        0x43, 0x42, 0x4f, 0x4d, 0x01, 0x04, 0x4e, 0x00, // CBOM, 1, use, 78 bytes
        0x01, 0x01, 0x00, b'c', // facade
        0x20, 0x01, 0x00, b'o', // operation
        0x30, 0x01, 0x00, b'a', // crate
        0x31, 0x01, 0x00, b'1', // crate version
        0x32, 0x04, 0x00, b'a', b':', b':', b'U', // path
        0x33, 0x01, 0x00, 0x09, // purpose code: identifier
        0x34, 0x0a, 0x00, b'i', b'd', b'e', b'n', b't', b'i', b'f', b'i', b'e',
        b'r', // its name
        0x35, 0x01, 0x00, b'p', // protects
        0x36, 0x01, 0x00, 0x00, // key form: none
        0x39, 0x01, 0x00, b'r', // reason
        0x3b, 0x01, 0x00, b'f', // file
        0x3c, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, // line 2
        0x3d, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00, // column 3
    ];
    assert_eq!(MINIMAL.to_vec().unwrap(), golden);
    assert_eq!(MINIMAL.encoded_len(), golden.len());
}

#[test]
fn a_binding_record_is_its_fields() {
    let binding = Binding::new(
        "acme_auth::crypto_uses::OPERATOR_KEY",
        "feature/acme/operator-key",
        "acme-server",
        "src/crypto_uses.rs",
        12,
    );
    let expected = record(
        5,
        &[
            (tag::FILE, b"src/crypto_uses.rs"),
            (tag::LINE, &12u32.to_le_bytes()),
            (tag::SLOT, b"acme_auth::crypto_uses::OPERATOR_KEY"),
            (tag::KEY_ID, b"feature/acme/operator-key"),
            (tag::BINDING_CRATE, b"acme-server"),
        ],
    );
    assert_eq!(binding.to_vec().unwrap(), expected);
}

#[test]
fn a_header_is_its_facade_algorithm_and_operation_records() {
    const SMALL: Header<'static> = Header::new(
        Facade::new("acme-crypto", "0.4.1").with_uses_on_every_entry_point(),
        &[Algorithm::new("sha-256", "SHA-256", Primitive::Hash).with_classical_bits(128)],
        &[Operation::new("digest.sha256", &["sha-256"])
            .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))
            .with_fips(FipsFlags::NONE.with_approved().with_certified())],
    );
    let mut expected = record(
        1,
        &[
            (tag::FACADE, b"acme-crypto"),
            (tag::FACADE_VERSION, b"0.4.1"),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1]),
        ],
    );
    expected.extend(record(
        2,
        &[
            (tag::FACADE, b"acme-crypto"),
            (tag::ALGORITHM, b"sha-256"),
            (tag::NAME, b"SHA-256"),
            (tag::PRIMITIVE, b"hash"),
            (tag::CLASSICAL_BITS, &128u16.to_le_bytes()),
        ],
    ));
    expected.extend(record(
        3,
        &[
            (tag::FACADE, b"acme-crypto"),
            (tag::OPERATION, b"digest.sha256"),
            (tag::RUNS, b"sha-256"),
            // digest is CycloneDX's fifth function: bit 4.
            (tag::FUNCTIONS, &0x0010u16.to_le_bytes()),
            (tag::FIPS, &[0b011]),
        ],
    ));
    const LEN: usize = SMALL.encoded_len();
    static BYTES: [u8; LEN] = SMALL.encode::<LEN>();
    assert_eq!(BYTES.as_slice(), expected.as_slice());
}

#[test]
fn a_cipher_suite_is_three_or_more_length_prefixed_texts() {
    let bytes = Header::new(
        Facade::new("f", "1").with_uses_on_every_entry_point(),
        &[
            Algorithm::new("a", "A", Primitive::Ae),
            Algorithm::protocol("tls", "TLS", ProtocolType::Tls)
                .with_cipher_suites(&[CipherSuite::new("S", "0x13,0x01", &["a"])]),
        ],
        &[],
    )
    .to_vec()
    .unwrap();
    let mut value = Vec::new();
    for part in ["S", "0x13,0x01", "a"] {
        value.extend(u16::try_from(part.len()).unwrap().to_le_bytes());
        value.extend(part.as_bytes());
    }
    let needle = [
        &[tag::CIPHER_SUITE],
        &u16::try_from(value.len()).unwrap().to_le_bytes()[..],
        &value,
    ]
    .concat();
    assert!(bytes.windows(needle.len()).any(|w| w == needle.as_slice()));
}

#[test]
fn every_record_round_trips_through_the_decoder() {
    let mut section = header().to_vec().unwrap();
    // Linker padding between records is skipped.
    section.extend([0u8; 7]);
    section.extend(RECORD);
    section.extend(
        Use::new(
            Site::new(
                "acme-server",
                "1.4.0",
                "acme_server::crypto_uses::REPORTS",
                "src/crypto_uses.rs",
                14,
                1,
            ),
            "acme-crypto",
            "aead.aes256gcm",
            Purpose::Confidentiality,
            "report passphrases",
            Key::Data {
                class: "report-passphrases",
                sealed_by: "acme_server::crypto_uses::MASTER_KEY",
            },
            "a database reader must not get them",
        )
        .with_fixed_by("nothing; chosen")
        .to_vec()
        .unwrap(),
    );
    section.extend(
        Binding::new(
            "acme_auth::crypto_uses::OPERATOR_KEY",
            "feature/acme/operator-key",
            "acme-server",
            "src/crypto_uses.rs",
            30,
        )
        .to_vec()
        .unwrap(),
    );
    section.extend([0u8; 16]);
    let records = decode_section(&section).unwrap();
    let kinds: Vec<Kind> = records.iter().map(Record::kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::Facade,
            Kind::Algorithm,
            Kind::Algorithm,
            Kind::Algorithm,
            Kind::Algorithm,
            Kind::Algorithm,
            Kind::Operation,
            Kind::Operation,
            Kind::Operation,
            Kind::Operation,
            Kind::Use,
            Kind::Use,
            Kind::Binding,
        ]
    );
    let Record::Facade(facade) = &records[0] else {
        panic!()
    };
    assert_eq!(facade.name, "acme-crypto");
    assert_eq!(facade.features, ["fips"]);
    let backend = facade.backend.as_ref().unwrap();
    assert_eq!(
        (backend.name.as_str(), backend.version.as_str()),
        ("aws-lc-rs", "1.19.0")
    );
    assert_eq!(backend.library.as_deref(), Some("AWS-LC"));
    let module = facade.module.as_ref().unwrap();
    assert!(module.fips_build);
    assert_eq!(module.certificate, CertificateStatus::InProcess);
    assert_eq!(module.certificate_date.as_deref(), Some("2026-12-18"));
    assert_eq!(module.symbol_prefix.as_deref(), Some("aws_lc_fips_0_14_4_"));
    assert!(facade.uses_on_every_entry_point);
    let Record::Algorithm(tls) = &records[5] else {
        panic!()
    };
    let protocol = tls.protocol.as_ref().unwrap();
    assert_eq!(protocol.kind, ProtocolType::Tls);
    assert_eq!(protocol.suites[0].name, "TLS_AES_256_GCM_SHA384");
    assert_eq!(protocol.suites[0].identifier, "0x13,0x02");
    assert_eq!(protocol.suites[0].algorithms, ["aes-256-gcm", "sha-256"]);
    assert_eq!(protocol.groups, ["x25519mlkem768"]);
    let Record::Operation(hmac) = &records[6] else {
        panic!()
    };
    assert_eq!(
        hmac.functions.iter().collect::<Vec<_>>(),
        [CryptoFunction::Tag]
    );
    assert!(hmac.fips.approved() && !hmac.fips.certified() && !hmac.fips.refused());
    assert_eq!(hmac.condition.as_deref(), Some("keys of at least 112 bits"));
    let Record::Use(session) = &records[10] else {
        panic!()
    };
    assert_eq!(session.path, "acme_server::crypto_uses::SESSION_TOKEN_MAC");
    assert_eq!(session.purpose.purpose(), Some(Purpose::Integrity));
    assert_eq!(
        session.key,
        KeyRecord::Inventory("feature/acme/session-signing".into())
    );
    assert_eq!((session.line, session.column), (7, 1));
    let Record::Use(reports) = &records[11] else {
        panic!()
    };
    assert_eq!(
        reports.key,
        KeyRecord::Data {
            class: "report-passphrases".into(),
            sealed_by: "acme_server::crypto_uses::MASTER_KEY".into()
        }
    );
    assert_eq!(reports.fixed_by.as_deref(), Some("nothing; chosen"));
    let Record::Binding(binding) = &records[12] else {
        panic!()
    };
    assert_eq!(binding.key_id, "feature/acme/operator-key");
    assert_eq!(binding.line, 30);
}

#[test]
fn the_encoder_refuses_what_the_format_forbids() {
    let base = SESSION_TOKEN_MAC;
    fn with(protects: &str, reason: &str) -> Result<usize, seaworthy_cbom::EncodeError> {
        Use::new(
            SITE,
            "acme-crypto",
            "hmac.sha256",
            Purpose::Integrity,
            protects,
            Key::None,
            reason,
        )
        .try_encoded_len()
    }
    assert!(base.try_encoded_len().is_ok());
    for (case, result) in [
        ("an empty reason", with("x", "")),
        ("an empty protects", with("", "x")),
        ("a two-line reason", with("x", "one\ntwo")),
        ("a control character", with("x\u{1b}[31m", "x")),
        ("protects over 120 bytes", with(&"p".repeat(121), "x")),
        ("a reason over 400 bytes", with("x", &"r".repeat(401))),
    ] {
        assert!(result.is_err(), "{case} was accepted");
    }
    assert_eq!(
        with("x", "").unwrap_err().message(),
        "seaworthy-cbom: a crypto use needs a reason"
    );
    assert!(with(&"p".repeat(120), &"r".repeat(400)).is_ok());
    fn header<'a>(
        facade: Facade<'a>,
        algorithms: &'a [Algorithm<'a>],
        operations: &'a [Operation<'a>],
    ) -> Result<usize, seaworthy_cbom::EncodeError> {
        Header::new(facade, algorithms, operations).try_encoded_len()
    }
    let f = Facade::new("f", "1");
    assert!(
        header(
            Facade::new("f", "1")
                .with_module(Module::new("m", "1").with_certificate_date("2026-13-01")),
            &[],
            &[]
        )
        .is_err()
    );
    assert!(
        header(
            Facade::new("f", "1")
                .with_module(Module::new("m", "1").with_certificate_date("18 Dec 2026")),
            &[],
            &[]
        )
        .is_err()
    );
    assert!(
        header(
            Facade::new("f", "1").with_backend_library("AWS-LC"),
            &[],
            &[]
        )
        .is_err()
    );
    assert!(
        header(
            f,
            &[Algorithm::new("a", "A", Primitive::Hash).with_quantum_level(7)],
            &[]
        )
        .is_err()
    );
    assert!(
        header(
            f,
            &[Algorithm::new("a", "A", Primitive::Hash).with_groups(&["b"])],
            &[]
        )
        .is_err()
    );
    assert!(header(f, &[], &[Operation::new("o", &[])]).is_err());
    assert!(
        header(
            f,
            &[Algorithm::protocol("t", "T", ProtocolType::Tls)
                .with_cipher_suites(&[CipherSuite::new("S", "1", &[])])],
            &[]
        )
        .is_err()
    );
    assert!(header(Facade::new("", "1"), &[], &[]).is_err());
    // A record over 65 535 bytes.
    let (x, y) = ("x".repeat(60_000), "y".repeat(10_000));
    let features = [x.as_str(), y.as_str()];
    assert!(header(Facade::new("f", "1").with_features(&features), &[], &[]).is_err());
    // A buffer smaller than the record.
    assert!(base.try_encode_into(&mut [0u8; 16]).is_err());
}

fn decode_error(bytes: &[u8]) -> DecodeErrorKind {
    decode_section(bytes).unwrap_err().kind
}

/// `RECORD` with field `which` (its index in tag order) replaced by `with`.
fn replace_field(which: usize, with: &[(u8, &[u8])]) -> Vec<u8> {
    let mut fields: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut at = 8;
    while at < RECORD.len() {
        let len = usize::from(u16::from_le_bytes([RECORD[at + 1], RECORD[at + 2]]));
        fields.push((RECORD[at], RECORD[at + 3..at + 3 + len].to_vec()));
        at += 3 + len;
    }
    let mut out: Vec<(u8, &[u8])> = Vec::new();
    for (i, (t, v)) in fields.iter().enumerate() {
        if i == which {
            out.extend_from_slice(with);
        } else {
            out.push((*t, v));
        }
    }
    record(4, &out)
}

#[test]
fn the_decoder_fails_closed() {
    let mut bytes = RECORD.to_vec();
    bytes[4] = 2;
    assert_eq!(decode_error(&bytes), DecodeErrorKind::UnknownMajor(2));
    let mut bytes = RECORD.to_vec();
    bytes[5] = 6;
    assert_eq!(decode_error(&bytes), DecodeErrorKind::UnknownKind(6));
    assert_eq!(
        decode_error(b"CBOX\x01\x04\x08\x00"),
        DecodeErrorKind::NoMagic
    );
    assert_eq!(decode_error(b"CBO"), DecodeErrorKind::BadLength);
    assert_eq!(decode_error(b"\0\0\x07junk"), DecodeErrorKind::NoMagic);
    assert_eq!(
        decode_error(&RECORD[..RECORD.len() - 1]),
        DecodeErrorKind::BadLength
    );
    let mut bytes = RECORD.to_vec();
    bytes[6] = 7;
    bytes[7] = 0;
    assert_eq!(decode_error(&bytes), DecodeErrorKind::BadLength);
    // A frame shorter than its last field.
    let mut short = RECORD.to_vec();
    let len = u16::try_from(RECORD.len() - 2).unwrap().to_le_bytes();
    short[6] = len[0];
    short[7] = len[1];
    short.truncate(RECORD.len() - 2);
    assert_eq!(decode_error(&short), DecodeErrorKind::FieldOverrun);
    // Field 0 is the facade, 5 the purpose code, 6 its name, 7 protects,
    // 8 the key form, 10 the reason, 12 the line.
    assert_eq!(
        decode_error(&replace_field(
            0,
            &[(tag::FACADE, b"a"), (tag::FACADE, b"b")]
        )),
        DecodeErrorKind::Repeated(tag::FACADE)
    );
    assert_eq!(
        decode_error(&replace_field(0, &[])),
        DecodeErrorKind::Missing(tag::FACADE)
    );
    assert_eq!(
        decode_error(&replace_field(0, &[(tag::FACADE, b"\xff\xfe")])),
        DecodeErrorKind::BadText(tag::FACADE)
    );
    assert_eq!(
        decode_error(&replace_field(0, &[(tag::FACADE, b"")])),
        DecodeErrorKind::BadText(tag::FACADE)
    );
    assert_eq!(
        decode_error(&replace_field(10, &[(tag::REASON, b"one\ntwo")])),
        DecodeErrorKind::BadText(tag::REASON)
    );
    assert_eq!(
        decode_error(&replace_field(
            10,
            &[(tag::REASON, "r".repeat(401).as_bytes())]
        )),
        DecodeErrorKind::BadValue(tag::REASON)
    );
    assert_eq!(
        decode_error(&replace_field(
            7,
            &[(tag::PROTECTS, "p".repeat(121).as_bytes())]
        )),
        DecodeErrorKind::BadValue(tag::PROTECTS)
    );
    assert_eq!(
        decode_error(&replace_field(12, &[(tag::LINE, &[7, 0])])),
        DecodeErrorKind::BadValue(tag::LINE)
    );
    assert_eq!(
        decode_error(&replace_field(8, &[(tag::KEY_FORM, &[6])])),
        DecodeErrorKind::BadValue(tag::KEY_FORM)
    );
    // A keyless form with a key text.
    assert_eq!(
        decode_error(&replace_field(8, &[(tag::KEY_FORM, &[0])])),
        DecodeErrorKind::Unexpected(tag::KEY)
    );
    // A known purpose code must carry its own name.
    assert_eq!(
        decode_error(&replace_field(6, &[(tag::PURPOSE_NAME, b"signature")])),
        DecodeErrorKind::BadValue(tag::PURPOSE_NAME)
    );
}

#[test]
fn the_decoder_skips_unknown_tags_and_reads_unknown_purposes() {
    // An unknown tag (0x7f) and an unknown purpose code with its name.
    let bytes = replace_field(5, &[(0x7f, b"a later addition"), (tag::PURPOSE, &[200])]);
    let bytes = {
        let mut fields_bytes = bytes;
        // Replace the purpose name too.
        let needle = [tag::PURPOSE_NAME, 9, 0];
        let at = fields_bytes.windows(3).position(|w| w == needle).unwrap();
        fields_bytes.splice(
            at..at + 3 + 9,
            [tag::PURPOSE_NAME, 6, 0, b'a', b'u', b'd', b'i', b't', b's'],
        );
        let len = u16::try_from(fields_bytes.len()).unwrap().to_le_bytes();
        fields_bytes[6] = len[0];
        fields_bytes[7] = len[1];
        fields_bytes
    };
    let (Record::Use(u), len) = decode_record(&bytes, 0).unwrap() else {
        panic!()
    };
    assert_eq!(len, bytes.len());
    assert_eq!(u.purpose.code, 200);
    assert_eq!(u.purpose.name, "audits");
    assert_eq!(u.purpose.purpose(), None);
}

#[test]
fn the_decoder_refuses_bad_header_values() {
    let operation = |functions: u16, fips: u8| {
        record(
            3,
            &[
                (tag::FACADE, b"f"),
                (tag::OPERATION, b"o"),
                (tag::RUNS, b"a"),
                (tag::FUNCTIONS, &functions.to_le_bytes()),
                (tag::FIPS, &[fips]),
            ],
        )
    };
    assert!(decode_section(&operation(0x1fff, 7)).is_ok());
    assert_eq!(
        decode_error(&operation(0x2000, 0)),
        DecodeErrorKind::BadValue(tag::FUNCTIONS)
    );
    assert_eq!(
        decode_error(&operation(0, 8)),
        DecodeErrorKind::BadValue(tag::FIPS)
    );
    let algorithm = |fields: &[(u8, &[u8])]| {
        let mut all: Vec<(u8, &[u8])> = vec![
            (tag::FACADE, b"f"),
            (tag::ALGORITHM, b"a"),
            (tag::NAME, b"A"),
        ];
        all.extend_from_slice(fields);
        record(2, &all)
    };
    assert_eq!(
        decode_error(&algorithm(&[])),
        DecodeErrorKind::Missing(tag::PRIMITIVE)
    );
    assert_eq!(
        decode_error(&algorithm(&[(tag::PRIMITIVE, b"teleport")])),
        DecodeErrorKind::BadValue(tag::PRIMITIVE)
    );
    assert_eq!(
        decode_error(&algorithm(&[
            (tag::PRIMITIVE, b"hash"),
            (tag::PROTOCOL, b"tls")
        ])),
        DecodeErrorKind::Unexpected(tag::PRIMITIVE)
    );
    assert_eq!(
        decode_error(&algorithm(&[(tag::PRIMITIVE, b"hash"), (tag::GROUP, b"g")])),
        DecodeErrorKind::Unexpected(tag::GROUP)
    );
    assert_eq!(
        decode_error(&algorithm(&[
            (tag::PRIMITIVE, b"hash"),
            (tag::QUANTUM_LEVEL, &[7])
        ])),
        DecodeErrorKind::BadValue(tag::QUANTUM_LEVEL)
    );
    assert_eq!(
        decode_error(&algorithm(&[
            (tag::PROTOCOL, b"tls"),
            (tag::CIPHER_SUITE, &[1, 0, b'S'])
        ])),
        DecodeErrorKind::BadValue(tag::CIPHER_SUITE)
    );
    let facade = |fields: &[(u8, &[u8])]| {
        let mut all: Vec<(u8, &[u8])> = vec![(tag::FACADE, b"f"), (tag::FACADE_VERSION, b"1")];
        all.extend_from_slice(fields);
        record(1, &all)
    };
    assert_eq!(
        decode_error(&facade(&[])),
        DecodeErrorKind::Missing(tag::USES_ON_EVERY_ENTRY_POINT)
    );
    assert_eq!(
        decode_error(&facade(&[(tag::USES_ON_EVERY_ENTRY_POINT, &[2])])),
        DecodeErrorKind::BadValue(tag::USES_ON_EVERY_ENTRY_POINT)
    );
    assert_eq!(
        decode_error(&facade(&[
            (tag::FIPS_BUILD, &[1]),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1])
        ])),
        DecodeErrorKind::Unexpected(tag::FIPS_BUILD)
    );
    assert_eq!(
        decode_error(&facade(&[
            (tag::MODULE, b"m"),
            (tag::MODULE_VERSION, b"1"),
            (tag::CERTIFICATE_STATUS, &[4]),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1])
        ])),
        DecodeErrorKind::BadValue(tag::CERTIFICATE_STATUS)
    );
    assert_eq!(
        decode_error(&facade(&[
            (tag::BACKEND_VERSION, b"1"),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1])
        ])),
        DecodeErrorKind::Unexpected(tag::BACKEND_VERSION)
    );
}

fn cbom_error(section: &[u8]) -> CbomError {
    Cbom::from_records(decode_section(section).unwrap()).unwrap_err()
}

#[test]
fn a_binarys_records_must_agree() {
    let header = header().to_vec().unwrap();
    // A use with no header for its facade.
    assert_eq!(
        cbom_error(&RECORD),
        CbomError::UnknownFacade(
            "the use acme_server::crypto_uses::SESSION_TOKEN_MAC".into(),
            "acme-crypto".into()
        )
    );
    // A use of an operation the header lacks.
    let unknown_op = Use::new(
        SITE,
        "acme-crypto",
        "hmac.sha1",
        Purpose::Integrity,
        "x",
        Key::None,
        "x",
    )
    .to_vec()
    .unwrap();
    assert!(matches!(
        cbom_error(&[header.clone(), unknown_op].concat()),
        CbomError::UnknownOperation(_, op) if op == "hmac.sha1"
    ));
    // An operation running an algorithm the header lacks.
    let bad_header = Header::new(
        Facade::new("acme-crypto", "1").with_uses_on_every_entry_point(),
        &[],
        &[Operation::new("o", &["missing"])],
    )
    .to_vec()
    .unwrap();
    assert_eq!(
        cbom_error(&bad_header),
        CbomError::UnknownAlgorithm("acme-crypto".into(), "missing".into())
    );
    // The same record twice counts once; two records for one path do not.
    let twice = [
        header.clone(),
        RECORD.to_vec(),
        vec![0; 3],
        RECORD.to_vec(),
        header.clone(),
    ]
    .concat();
    let cbom = Cbom::from_records(decode_section(&twice).unwrap()).unwrap();
    assert_eq!(cbom.uses.len(), 1);
    assert_eq!(cbom.facades.len(), 1);
    let other = Use::new(
        SITE,
        "acme-crypto",
        "hmac.sha256",
        Purpose::Integrity,
        "other",
        Key::None,
        "x",
    )
    .to_vec()
    .unwrap();
    assert_eq!(
        cbom_error(&[header.clone(), RECORD.to_vec(), other].concat()),
        CbomError::DuplicateUse("acme_server::crypto_uses::SESSION_TOKEN_MAC".into())
    );
    // A slot bound to two keys.
    let bind =
        |key: &'static str, line| Binding::new("s::K", key, "c", "f", line).to_vec().unwrap();
    assert_eq!(
        Cbom::from_records(decode_section(&[bind("a/b", 1), bind("a/b", 2)].concat()).unwrap())
            .unwrap()
            .bindings
            .len(),
        1
    );
    assert_eq!(
        cbom_error(&[bind("a/b", 1), bind("a/c", 2)].concat()),
        CbomError::ConflictingBinding("s::K".into())
    );
    // Two facades on one backend naming different modules.
    let on = |name: &'static str, module: &'static str| {
        Header::new(
            Facade::new(name, "1")
                .with_backend("aws-lc-rs", "1.19.0")
                .with_module(Module::new(module, "1"))
                .with_uses_on_every_entry_point(),
            &[],
            &[],
        )
        .to_vec()
        .unwrap()
    };
    assert!(
        Cbom::from_records(decode_section(&[on("a", "M"), on("b", "M")].concat()).unwrap()).is_ok()
    );
    assert_eq!(
        cbom_error(&[on("a", "M"), on("b", "N")].concat()),
        CbomError::ConflictingModules("aws-lc-rs 1.19.0".into())
    );
}

#[test]
fn a_validated_module_states_its_certification_levels() {
    const LEVELS: &[CertificationLevel] = &[CertificationLevel::Fips140v3Level1];
    const VALIDATED: Header<'static> = Header::new(
        Facade::new("f", "1")
            .with_module(
                Module::new("m", "3.0")
                    .with_fips_build(true)
                    .with_certificate(CertificateStatus::Validated)
                    .with_certificate_number("4816")
                    .with_certification_levels(LEVELS),
            )
            .with_uses_on_every_entry_point(),
        &[],
        &[],
    );
    let expected = record(
        1,
        &[
            (tag::FACADE, b"f"),
            (tag::FACADE_VERSION, b"1"),
            (tag::MODULE, b"m"),
            (tag::MODULE_VERSION, b"3.0"),
            (tag::FIPS_BUILD, &[1]),
            (tag::CERTIFICATE_STATUS, &[3]),
            (tag::CERTIFICATE_NUMBER, b"4816"),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1]),
            (tag::CERTIFICATION_LEVEL, b"fips140-3-l1"),
        ],
    );
    assert_eq!(VALIDATED.to_vec().unwrap(), expected);
    let records = decode_section(&expected).unwrap();
    let [Record::Facade(facade)] = records.as_slice() else {
        panic!()
    };
    let module = facade.module.as_ref().unwrap();
    assert_eq!(
        module.certification_levels,
        [CertificationLevel::Fips140v3Level1]
    );
    // A level without a validated certificate is refused, both ways.
    assert!(
        Header::new(
            Facade::new("f", "1").with_module(
                Module::new("m", "3.0")
                    .with_certificate(CertificateStatus::InProcess)
                    .with_certification_levels(LEVELS)
            ),
            &[],
            &[]
        )
        .try_encoded_len()
        .is_err()
    );
    let in_process = record(
        1,
        &[
            (tag::FACADE, b"f"),
            (tag::FACADE_VERSION, b"1"),
            (tag::MODULE, b"m"),
            (tag::MODULE_VERSION, b"3.0"),
            (tag::CERTIFICATE_STATUS, &[2]),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1]),
            (tag::CERTIFICATION_LEVEL, b"fips140-3-l1"),
        ],
    );
    assert_eq!(
        decode_error(&in_process),
        DecodeErrorKind::Unexpected(tag::CERTIFICATION_LEVEL)
    );
    // A spelling this reader does not know, or a level without a module.
    let unknown = record(
        1,
        &[
            (tag::FACADE, b"f"),
            (tag::FACADE_VERSION, b"1"),
            (tag::MODULE, b"m"),
            (tag::MODULE_VERSION, b"3.0"),
            (tag::CERTIFICATE_STATUS, &[3]),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1]),
            (tag::CERTIFICATION_LEVEL, b"fips140-4-l9"),
        ],
    );
    assert_eq!(
        decode_error(&unknown),
        DecodeErrorKind::BadValue(tag::CERTIFICATION_LEVEL)
    );
    let no_module = record(
        1,
        &[
            (tag::FACADE, b"f"),
            (tag::FACADE_VERSION, b"1"),
            (tag::USES_ON_EVERY_ENTRY_POINT, &[1]),
            (tag::CERTIFICATION_LEVEL, b"fips140-3-l1"),
        ],
    );
    assert_eq!(
        decode_error(&no_module),
        DecodeErrorKind::Unexpected(tag::CERTIFICATION_LEVEL)
    );
}
