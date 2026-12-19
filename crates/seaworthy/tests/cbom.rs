//! The CBOM part of every SBOM, end to end: a product's cores carry
//! crypto-use records (and `cargo auditable` data); `verify`, `layout` and
//! `package` run as a release runs them; each artifact's `.cdx.json` then
//! lists the cores' uses, keys, algorithms and module, the declared
//! third-party cryptography of the crates they link, and each binary's
//! scope, reproducibly. A shipped use of the `test` purpose is refused.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::Path;

use common::{CPUS, Elf, Pe, V2, acme_artifacts, record, release, write};

use seaworthy::config::Config;
use seaworthy::inputs::{LINUX, WINDOWS};
use seaworthy::package::{Kind, Options, Signing, package};
use seaworthy_cbom::{
    Algorithm, CertificateStatus, CertificationLevel, CryptoFunction, CryptoFunctions, Facade,
    FipsFlags, Header, Key, Mode, Module, Operation, Primitive, Purpose, Site, Use,
};
use serde_json::Value;

const DECLARATIONS: &str = r#"
format = "seaworthy-crypto-declarations:1"

[[declaration]]
id = "websocket-accept"
crate = "sha1"
parents = ["tungstenite"]
algorithm = "SHA-1"
primitive = "hash"
purpose = "interoperability"
fixed-by = "RFC 6455"
reached = true
reason = "the WebSocket handshake's accept key"

[[declaration]]
id = "unlinked"
crate = "md-5"
algorithm = "MD5"
purpose = "interoperability"
reached = false
reason = "no binary of this product links it"
"#;

/// The declarations file's path as a TOML string: written by the TOML
/// library, so a Windows path's backslashes (`C:\Users\RUNNER~1\…`, where
/// `\U` and `\u` would start an escape) and any other character arrive as
/// they are.
fn toml_path(path: &Path) -> String {
    toml::Value::String(path.display().to_string()).to_string()
}

fn config(declarations: &Path) -> Config {
    Config::parse(&format!(
        r#"
[defaults]
vendor = "Acme"
targets = ["x86-64-v3", "x86-64-v2"]
channel = "stable"
release-signatures = ["ml-dsa-87"]
maintainer = "Acme <pkg@acme.test>"
license = "MIT"
crypto-declarations = {}

[product.tool]
display-name = "Acme Super Tool"
description = "A tool."
executable = "AcmeTool"
core = "acme_core"
helper = "AcmeToolUpdate"
sidecars.windows = ["extra_*.dll"]
outputs = ["zip", "tar"]

[product.tool.service]
name = "AcmeToolService"
account = "local-system"
state-directory = "acme/tool"
"#,
        toml_path(declarations)
    ))
    .expect("valid config")
}

/// `cargo auditable`'s `.dep-v0` payload.
fn dep_v0() -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(
        br#"{"packages":[
  {"name":"acme_core","version":"1.4.0","source":"local","kind":"runtime","dependencies":[1,2],"root":true},
  {"name":"aws-lc-rs","version":"1.19.0","source":"crates.io","kind":"runtime","dependencies":[]},
  {"name":"tungstenite","version":"0.28.0","source":"crates.io","kind":"runtime","dependencies":[3]},
  {"name":"sha1","version":"0.10.6","source":"crates.io","kind":"runtime","dependencies":[]}
]}"#,
        6,
    )
}

const AES: Algorithm<'static> = Algorithm::new("aes-256-gcm", "AES-256-GCM", Primitive::Ae)
    .with_parameter_set("256")
    .with_mode(Mode::Gcm)
    .with_oid("2.16.840.1.101.3.4.1.46")
    .with_classical_bits(256)
    .with_quantum_level(5);
const AEAD: Operation<'static> = Operation::new("aead.aes256gcm", &["aes-256-gcm"])
    .with_functions(CryptoFunctions::of(&[
        CryptoFunction::Keygen,
        CryptoFunction::Encrypt,
        CryptoFunction::Decrypt,
    ]))
    .with_fips(FipsFlags::NONE.with_approved());

/// The facade's header: AWS-LC through aws-lc-rs.
fn header() -> Vec<u8> {
    Header::new(
        Facade::new("acme-crypto", "0.4.1")
            .with_backend("aws-lc-rs", "1.19.0")
            .with_backend_library("AWS-LC")
            .with_module(Module::new("AWS-LC", "1.66.0").with_certificate(CertificateStatus::None))
            .with_uses_on_every_entry_point(),
        &[AES],
        &[AEAD],
    )
    .to_vec()
    .unwrap()
}

/// A use of the facade's AEAD, defined in the core crate.
fn aead_use(name: &str, purpose: Purpose) -> Vec<u8> {
    let path = format!("acme_core::crypto_uses::{name}");
    Use::new(
        Site::new(
            "acme_core",
            "1.4.0",
            &path,
            "crates/core/src/crypto_uses.rs",
            7,
            1,
        ),
        "acme-crypto",
        "aead.aes256gcm",
        purpose,
        "the documents the tool stores",
        Key::Inventory("feature/acme/storage-key"),
        "documents at rest must be unreadable without the key",
    )
    .to_vec()
    .unwrap()
}

/// The fixture artifacts, with records and `cargo auditable` data in every
/// core: an ELF use in its own section, a PE use in `.cbom`.
fn artifacts(root: &Path) {
    acme_artifacts(root);
    for cpu in CPUS {
        write(
            root,
            &format!("{LINUX}/cores/{cpu}/libacme_core.so"),
            &Elf {
                sections: vec![
                    (".cpureq".into(), record(LINUX, cpu, V2)),
                    (".dep-v0".into(), dep_v0()),
                    (".cbom".into(), header()),
                    (
                        ".cbom.acme_core.STORAGE".into(),
                        aead_use("STORAGE", Purpose::Confidentiality),
                    ),
                ],
                needed: vec!["libc.so.6".into()],
                symbols: vec![("seaworthy_core_main".into(), true)],
                ..Elf::default()
            }
            .build(),
        );
        // The fixture PE builder leaves header room for one section more
        // than a core has (the version stamp's): the records go into the
        // core's sidecar DLL, a binary of the tree like any other.
        write(
            root,
            &format!("{WINDOWS}/cores/{cpu}/extra_1.dll"),
            &Pe {
                sections: vec![
                    (".text".into(), b"x".to_vec()),
                    (
                        ".cbom".into(),
                        [header(), aead_use("STORAGE", Purpose::Confidentiality)].concat(),
                    ),
                ],
                imports: vec![],
                executable: false,
            }
            .build(),
        );
    }
}

/// Packages the product from `make`'s artifacts into `out`.
fn build(
    out: &Path,
    config: &Config,
    make: fn(&Path),
) -> Result<Vec<seaworthy::package::Artifact>, seaworthy::DistError> {
    let input = out.join("artifacts");
    make(&input);
    let verified = seaworthy::verify::verify(config, "tool", &input).expect("verifies");
    let layouts = seaworthy::layout::layout(
        config,
        "tool",
        &verified,
        &out.join("dist"),
        seaworthy::layout::Options {
            strip: false,
            ..seaworthy::layout::Options::default()
        },
    )
    .expect("lays out");
    package(
        config,
        "tool",
        &layouts,
        &out.join("dist"),
        &Options {
            release: release(),
            mtime: 1_700_000_000,
            nfpm: "nfpm".into(),
            wix: None,
            build: seaworthy::sign::BuildId::default(),
        },
        &Signing::default(),
    )
}

fn sbom_of(artifacts: &[seaworthy::package::Artifact], suffix: &str) -> (Value, Vec<u8>) {
    let path = artifacts
        .iter()
        .find(|a| a.kind == Kind::Sbom && a.path.to_string_lossy().ends_with(suffix))
        .unwrap_or_else(|| panic!("no {suffix}"))
        .path
        .clone();
    let bytes = std::fs::read(&path).unwrap();
    (serde_json::from_slice(&bytes).unwrap(), bytes)
}

fn component(doc: &Value, matches: impl Fn(&str) -> bool) -> Vec<&Value> {
    doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| matches(c["bom-ref"].as_str().unwrap()))
        .collect()
}

fn property<'a>(component: &'a Value, name: &str) -> Vec<&'a str> {
    component["properties"]
        .as_array()
        .map(|p| {
            p.iter()
                .filter(|p| p["name"] == name)
                .map(|p| p["value"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

fn dependency<'a>(doc: &'a Value, reference: &str, field: &str) -> Vec<&'a str> {
    doc["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == reference)
        .and_then(|d| d[field].as_array())
        .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
        .unwrap_or_default()
}

#[test]
fn every_artifacts_sbom_carries_its_binaries_cryptography() {
    let tmp = tempfile::tempdir().unwrap();
    let declarations = tmp.path().join("crypto-declarations.toml");
    std::fs::write(&declarations, DECLARATIONS).unwrap();
    let config = config(&declarations);
    let first = build(&tmp.path().join("a"), &config, artifacts).unwrap();
    let second = build(&tmp.path().join("b"), &config, artifacts).unwrap();

    let (tar, tar_bytes) = sbom_of(&first, ".tar.zst.cdx.json");
    assert_eq!(tar["specVersion"], "1.7");
    // Byte for byte, twice: the serial number and timestamp rules hold.
    assert_eq!(tar_bytes, sbom_of(&second, ".tar.zst.cdx.json").1);
    assert_eq!(tar["metadata"]["timestamp"], "2023-11-14T22:13:20Z");

    // Each core: its scope, and a dependency on the use.
    let cores = component(&tar, |r| {
        r.starts_with("file:") && r.contains("libacme_core")
    });
    assert_eq!(cores.len(), 2);
    for core in &cores {
        assert_eq!(property(core, "seaworthy:crypto-scope"), ["linked"]);
        assert_eq!(
            property(core, "seaworthy:crypto-records"),
            ["format 1; 1 uses; 1 facades"]
        );
        let reference = core["bom-ref"].as_str().unwrap();
        let depends = dependency(&tar, reference, "dependsOn");
        assert!(
            depends.contains(&"use:acme_core::crypto_uses::STORAGE"),
            "{depends:?}"
        );
        assert!(
            depends.contains(&"declared:websocket-accept"),
            "{depends:?}"
        );
        assert!(
            depends.contains(&"crate:acme_core@1.4.0:local"),
            "{depends:?}"
        );
    }
    // A binary without records: its scope, nothing more.
    let launcher = component(&tar, |r| r == "file:/opt/acme/tool/AcmeTool");
    assert_eq!(property(launcher[0], "seaworthy:crypto-scope"), ["none"]);
    assert!(property(launcher[0], "seaworthy:crypto-records").is_empty());
    // A non-binary file has no crypto properties at all.

    // The use: one asset, whichever CPU level's core it came from.
    let uses = component(&tar, |r| r.starts_with("use:"));
    assert_eq!(uses.len(), 1);
    let storage = uses[0];
    assert_eq!(storage["name"], "AES-256-GCM");
    assert_eq!(
        storage["description"],
        "documents at rest must be unreadable without the key"
    );
    assert_eq!(property(storage, "seaworthy:purpose"), ["confidentiality"]);
    assert_eq!(
        property(storage, "seaworthy:key"),
        ["inventory:feature/acme/storage-key"]
    );
    let algorithm = &storage["cryptoProperties"]["algorithmProperties"];
    assert_eq!(algorithm["implementationPlatform"], "x86_64");
    // A standard (non-FIPS) build: no certification level.
    assert_eq!(algorithm["certificationLevel"], serde_json::json!(["none"]));
    assert_eq!(
        dependency(&tar, "use:acme_core::crypto_uses::STORAGE", "dependsOn"),
        ["key:feature/acme/storage-key"]
    );
    let key = component(&tar, |r| r == "key:feature/acme/storage-key");
    assert_eq!(
        key[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"],
        256
    );

    // The backend: the SBOM's own crate component, with the module, which
    // provides the use.
    let backend = component(&tar, |r| r == "pkg:cargo/aws-lc-rs@1.19.0");
    assert_eq!(backend.len(), 1);
    assert_eq!(backend[0]["type"], "library");
    assert_eq!(
        property(backend[0], "seaworthy:crypto-module"),
        ["AWS-LC 1.66.0"]
    );
    assert_eq!(
        property(backend[0], "seaworthy:crypto-module-fips-build"),
        ["false"]
    );
    assert_eq!(
        dependency(&tar, "pkg:cargo/aws-lc-rs@1.19.0", "provides"),
        ["use:acme_core::crypto_uses::STORAGE"]
    );

    // The declared third-party implementation the cores link; not the one
    // they do not.
    let declared = component(&tar, |r| r.starts_with("declared:"));
    assert_eq!(declared.len(), 1);
    assert_eq!(declared[0]["name"], "SHA-1");
    assert_eq!(declared[0]["evidence"]["identity"][0]["confidence"], 0.6);
    assert_eq!(
        dependency(&tar, "pkg:cargo/sha1@0.10.6", "provides"),
        ["declared:websocket-accept"]
    );
    // Declarations beside the records: the cores' cryptography is
    // incomplete.
    let compositions = tar["compositions"].as_array().unwrap();
    assert_eq!(compositions.len(), 2);
    assert!(compositions.iter().all(|c| c["aggregate"] == "incomplete"));

    // The Windows zip: PE without known LTO is an upper bound.
    let (zip, _) = sbom_of(&first, ".zip.cdx.json");
    // The CPU levels' sidecars are the same bytes: one installed file.
    let dlls = component(&zip, |r| r.starts_with("file:") && r.contains("extra_1"));
    assert_eq!(dlls.len(), 1);
    for dll in dlls {
        assert_eq!(property(dll, "seaworthy:crypto-scope"), ["compiled"]);
    }
    assert_eq!(component(&zip, |r| r.starts_with("use:")).len(), 1);

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(dir.join("seaworthy-package-tar.cdx.json"), &tar_bytes).unwrap();
    std::fs::write(
        dir.join("seaworthy-package-zip.cdx.json"),
        sbom_of(&first, ".zip.cdx.json").1,
    )
    .unwrap();
}

#[test]
fn a_shipped_test_use_is_refused() {
    fn with_test_use(root: &Path) {
        artifacts(root);
        for cpu in CPUS {
            write(
                root,
                &format!("{LINUX}/cores/{cpu}/libacme_core.so"),
                &Elf {
                    sections: vec![
                        (".cpureq".into(), record(LINUX, cpu, V2)),
                        (".cbom".into(), header()),
                        (
                            ".cbom.acme_core.FIXTURE".into(),
                            aead_use("FIXTURE", Purpose::Test),
                        ),
                    ],
                    needed: vec!["libc.so.6".into()],
                    symbols: vec![("seaworthy_core_main".into(), true)],
                    ..Elf::default()
                }
                .build(),
            );
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let declarations = tmp.path().join("crypto-declarations.toml");
    std::fs::write(&declarations, DECLARATIONS).unwrap();
    let error = build(tmp.path(), &config(&declarations), with_test_use).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("acme_core::crypto_uses::FIXTURE has the test purpose"),
        "{error}"
    );
}

#[test]
fn malformed_records_fail_the_package() {
    fn with_bad_records(root: &Path) {
        artifacts(root);
        for cpu in CPUS {
            write(
                root,
                &format!("{LINUX}/cores/{cpu}/libacme_core.so"),
                &Elf {
                    sections: vec![
                        (".cpureq".into(), record(LINUX, cpu, V2)),
                        // A use whose facade's header the binary lacks.
                        (
                            ".cbom.acme_core.STORAGE".into(),
                            aead_use("STORAGE", Purpose::Integrity),
                        ),
                        // A record of a format this seaworthy does not know.
                        (".cbom".into(), b"CBOM\x02\x04\x08\x00".to_vec()),
                    ],
                    needed: vec!["libc.so.6".into()],
                    symbols: vec![("seaworthy_core_main".into(), true)],
                    ..Elf::default()
                }
                .build(),
            );
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let declarations = tmp.path().join("crypto-declarations.toml");
    std::fs::write(&declarations, DECLARATIONS).unwrap();
    let error = build(tmp.path(), &config(&declarations), with_bad_records).unwrap_err();
    assert!(error.to_string().contains("format 2"), "{error}");
}

#[test]
fn the_declarations_file_is_checked() {
    use seaworthy::crypto_declarations::parse;
    assert_eq!(parse(DECLARATIONS).unwrap().len(), 2);
    for (case, text) in [
        (
            "another format",
            "format = \"seaworthy-crypto-declarations:2\"",
        ),
        (
            "an unknown purpose",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"a\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"fun\"\nreached = true\nreason = \"r\"",
        ),
        (
            "the test purpose",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"a\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"test\"\nreached = true\nreason = \"r\"",
        ),
        (
            "a bad id",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"A B\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"identifier\"\nreached = true\nreason = \"r\"",
        ),
        (
            "a duplicate id",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"a\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"identifier\"\nreached = true\nreason = \"r\"\n[[declaration]]\nid = \"a\"\ncrate = \"d\"\nalgorithm = \"A\"\npurpose = \"identifier\"\nreached = true\nreason = \"r\"",
        ),
        (
            "an unknown key",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"a\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"identifier\"\nreached = true\nreason = \"r\"\nowner = \"x\"",
        ),
        (
            "a two-line reason",
            "format = \"seaworthy-crypto-declarations:1\"\n[[declaration]]\nid = \"a\"\ncrate = \"c\"\nalgorithm = \"A\"\npurpose = \"identifier\"\nreached = true\nreason = \"one\\ntwo\"",
        ),
    ] {
        assert!(parse(text).is_err(), "{case} was accepted");
    }
}

/// A FIPS build's header: a validated module at FIPS 140-3 level 1.
fn fips_header() -> Vec<u8> {
    const LEVELS: &[CertificationLevel] = &[CertificationLevel::Fips140v3Level1];
    const OPERATIONS: &[Operation<'static>] = &[Operation::new("aead.aes256gcm", &["aes-256-gcm"])
        .with_functions(CryptoFunctions::of(&[
            CryptoFunction::Keygen,
            CryptoFunction::Encrypt,
            CryptoFunction::Decrypt,
        ]))
        .with_fips(FipsFlags::NONE.with_approved().with_certified())];
    Header::new(
        Facade::new("acme-crypto", "0.4.1")
            .with_features(&["fips"])
            .with_backend("aws-lc-rs", "1.19.0")
            .with_backend_library("AWS-LC")
            .with_module(
                Module::new("AWS-LC FIPS", "3.0.0")
                    .with_fips_build(true)
                    .with_certificate(CertificateStatus::Validated)
                    .with_certificate_number("4816")
                    .with_certification_levels(LEVELS),
            )
            .with_uses_on_every_entry_point(),
        &[AES],
        OPERATIONS,
    )
    .to_vec()
    .unwrap()
}

/// FIPS cores beside a standard build's update helper, each with the same
/// use.
fn fips_cores_and_a_standard_helper(root: &Path) {
    artifacts(root);
    for cpu in CPUS {
        write(
            root,
            &format!("{LINUX}/cores/{cpu}/libacme_core.so"),
            &Elf {
                sections: vec![
                    (".cpureq".into(), record(LINUX, cpu, V2)),
                    (".dep-v0".into(), dep_v0()),
                    (".cbom".into(), fips_header()),
                    (
                        ".cbom.acme_core.STORAGE".into(),
                        aead_use("STORAGE", Purpose::Confidentiality),
                    ),
                ],
                needed: vec!["libc.so.6".into()],
                symbols: vec![("seaworthy_core_main".into(), true)],
                ..Elf::default()
            }
            .build(),
        );
    }
    write(
        root,
        &format!("{LINUX}/helper/AcmeToolUpdate"),
        &Elf {
            sections: vec![
                (".dep-v0".into(), dep_v0()),
                (".cbom".into(), header()),
                (
                    ".cbom.acme_core.STORAGE".into(),
                    aead_use("STORAGE", Purpose::Confidentiality),
                ),
            ],
            needed: vec!["libc.so.6".into()],
            interp: Some(common::LOADER.into()),
            ..Elf::default()
        }
        .build(),
    );
}

#[test]
fn a_fips_core_beside_a_standard_helper_is_described_per_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let declarations = tmp.path().join("crypto-declarations.toml");
    std::fs::write(&declarations, DECLARATIONS).unwrap();
    let config = config(&declarations);
    let built = build(tmp.path(), &config, fips_cores_and_a_standard_helper).unwrap();
    let (tar, bytes) = sbom_of(&built, ".tar.zst.cdx.json");
    let helper = component(&tar, |r| r.starts_with("file:") && r.contains("/libexec/"));
    let helper_ref = helper[0]["bom-ref"].as_str().unwrap().to_owned();
    let cores: Vec<String> = component(&tar, |r| {
        r.starts_with("file:") && r.contains("libacme_core")
    })
    .iter()
    .map(|c| c["bom-ref"].as_str().unwrap().to_owned())
    .collect();
    assert_eq!(cores.len(), 2);
    // Three binaries, two descriptions: each binary its own use.
    let uses = component(&tar, |r| r.starts_with("use:"));
    assert_eq!(uses.len(), 3, "{uses:?}");
    for binary in cores.iter().chain([&helper_ref]) {
        let own = format!(
            "use:acme_core::crypto_uses::STORAGE@{}",
            binary.strip_prefix("file:").unwrap()
        );
        assert!(
            dependency(&tar, binary, "dependsOn").contains(&own.as_str()),
            "{binary}"
        );
        let asset = component(&tar, |r| r == own)[0];
        let level = &asset["cryptoProperties"]["algorithmProperties"]["certificationLevel"];
        if binary == &helper_ref {
            assert_eq!(*level, serde_json::json!(["none"]));
            assert_eq!(property(asset, "seaworthy:fips-approved"), ["true"]);
        } else {
            assert_eq!(*level, serde_json::json!(["fips140-3-l1"]));
        }
    }
    // The module: on each binary, since they disagree.
    for core in &cores {
        let file = component(&tar, |r| r == core)[0];
        assert_eq!(
            property(file, "seaworthy:crypto-module-fips-build"),
            ["true"]
        );
        assert_eq!(
            property(file, "seaworthy:crypto-module"),
            ["AWS-LC FIPS 3.0.0"]
        );
    }
    assert_eq!(
        property(helper[0], "seaworthy:crypto-module-fips-build"),
        ["false"]
    );
    let backend = component(&tar, |r| r == "pkg:cargo/aws-lc-rs@1.19.0")[0];
    assert_eq!(property(backend, "seaworthy:crypto-library"), ["AWS-LC"]);
    assert!(property(backend, "seaworthy:crypto-module").is_empty());
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(dir.join("seaworthy-package-two-builds.cdx.json"), bytes).unwrap();
}

/// The configuration the tests build takes any path as it is: a Windows
/// path, its short name (`RUNNER~1`) and its backslashes, a space, quotes.
/// Pasted into a TOML basic string by hand, the first fails to parse
/// (`\U` and `\u` start unicode escapes), as it did on GitHub's Windows
/// runner.
#[test]
fn a_windows_path_reaches_the_configuration_as_it_is() {
    for path in [
        r"C:\Users\RUNNER~1\AppData\Local\Temp\.tmpBhtmrF\crypto-declarations.toml",
        r#"D:\a\seaworthy\seaworthy\x y\it's "quoted".toml"#,
        "/tmp/plain/crypto-declarations.toml",
    ] {
        let config = config(Path::new(path));
        assert_eq!(
            config.defaults.crypto_declarations.as_deref(),
            Some(Path::new(path)),
            "{path}"
        );
    }
    let by_hand = format!(
        "[defaults]\nvendor = \"Acme\"\ncrypto-declarations = \"{}\"\n",
        r"C:\Users\RUNNER~1\x.toml"
    );
    assert!(toml::from_str::<toml::Table>(&by_hand).is_err());
}
