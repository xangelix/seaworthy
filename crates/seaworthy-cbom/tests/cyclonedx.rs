//! The CycloneDX 1.7 mapping: uses, keys (inventory, bound and unbound
//! slots, data keys, derived uses), protocols and their algorithms, the
//! backend library, the `declared` scope, third-party declarations,
//! determinism, and the refusal to merge two descriptions of one bom-ref.
//! The document it builds is written to `CARGO_TARGET_TMPDIR` for an
//! offline schema check.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use seaworthy_cbom::cyclonedx::{
    Assets, Binary, Declaration, Dependency, MappingError, SPEC_VERSION,
};
use seaworthy_cbom::decode::{Cbom, decode_section};
use seaworthy_cbom::{
    Algorithm, Architecture, Binding, CertificateStatus, CipherSuite, CryptoFunction,
    CryptoFunctions, Facade, FipsFlags, Header, Key, Mode, Module, Operation, Primitive,
    ProtocolType, Purpose, Scope, Site, Use,
};
use serde_json::{Value, json};

const AES: Algorithm<'static> = Algorithm::new("aes-256-gcm", "AES-256-GCM", Primitive::Ae)
    .with_parameter_set("256")
    .with_mode(Mode::Gcm)
    .with_oid("2.16.840.1.101.3.4.1.46")
    .with_classical_bits(256)
    .with_quantum_level(5);
const HMAC: Algorithm<'static> = Algorithm::new("hmac-sha256", "HMAC-SHA-256", Primitive::Mac)
    .with_parameter_set("256")
    .with_oid("1.2.840.113549.2.9")
    .with_classical_bits(256)
    .with_quantum_level(5);
const HKDF: Algorithm<'static> = Algorithm::new("hkdf-sha256", "HKDF-SHA-256", Primitive::Kdf);
const MLDSA: Algorithm<'static> = Algorithm::new("ml-dsa-87", "ML-DSA-87", Primitive::Signature)
    .with_parameter_set("ML-DSA-87")
    .with_oid("2.16.840.1.101.3.4.3.19")
    .with_quantum_level(5);
const RSA: Algorithm<'static> =
    Algorithm::new("rsa-4096", "RSA-4096", Primitive::Signature).with_parameter_set("4096");
const SHA384: Algorithm<'static> = Algorithm::new("sha-384", "SHA-384", Primitive::Hash);
const GROUP: Algorithm<'static> =
    Algorithm::new("x25519mlkem768", "X25519MLKEM768", Primitive::KeyAgree);
const TLS: Algorithm<'static> = Algorithm::protocol("tls", "TLS", ProtocolType::Tls)
    .with_versions(&["1.3"])
    .with_cipher_suites(&[CipherSuite::new(
        "TLS_AES_256_GCM_SHA384",
        "0x13,0x02",
        &["aes-256-gcm", "sha-384"],
    )])
    .with_groups(&["x25519mlkem768"])
    .with_signature_algorithms(&["mldsa87"]);

const APPROVED: FipsFlags = FipsFlags::NONE.with_approved();
const OPERATIONS: &[Operation<'static>] = &[
    Operation::new("aead.aes256gcm", &["aes-256-gcm"])
        .with_functions(CryptoFunctions::of(&[
            CryptoFunction::Encrypt,
            CryptoFunction::Decrypt,
        ]))
        .with_fips(APPROVED),
    Operation::new("hmac.sha256", &["hmac-sha256"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Tag]))
        .with_fips(APPROVED)
        .with_condition("keys of at least 112 bits"),
    Operation::new("hkdf.sha256", &["hkdf-sha256"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Keyderive]))
        .with_fips(APPROVED),
    Operation::new("sign.ca", &["ml-dsa-87", "rsa-4096"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Sign]))
        .with_fips(APPROVED)
        .with_key_use_policy("certificate-authority"),
    Operation::new("mldsa.verify", &["ml-dsa-87"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Verify]))
        .with_fips(APPROVED),
    Operation::new("aead.caller-nonce", &["aes-256-gcm"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Encrypt]))
        .with_fips(FipsFlags::NONE.with_refused()),
    Operation::new("tls.client", &["tls"]).with_fips(APPROVED),
];

fn facade() -> Header<'static> {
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
                    .with_certificate_url("https://example.com/modules/aws-lc")
                    .with_symbol_prefix("aws_lc_fips_0_14_4_"),
            )
            .with_uses_on_every_entry_point(),
        &[AES, HMAC, HKDF, MLDSA, RSA, SHA384, GROUP, TLS],
        OPERATIONS,
    )
}

/// A second facade not yet on uses: its header is the binary's list.
fn legacy() -> Header<'static> {
    const ALGORITHMS: &[Algorithm<'static>] =
        &[Algorithm::new("sha-256", "SHA-256", Primitive::Hash)];
    const OPERATIONS: &[Operation<'static>] = &[Operation::new("digest.sha256", &["sha-256"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))];
    Header::new(
        Facade::new("acme-legacy-crypto", "0.1.0"),
        ALGORITHMS,
        OPERATIONS,
    )
}

fn site(name: &'static str, line: u32) -> Site<'static> {
    Site::new(
        "acme-server",
        "1.4.0",
        name,
        "crates/acme-server/src/crypto_uses.rs",
        line,
        1,
    )
}

fn uses() -> Vec<Use<'static>> {
    vec![
        Use::new(
            site("acme_server::crypto_uses::MASTER_KEY", 7),
            "acme-crypto",
            "aead.aes256gcm",
            Purpose::Confidentiality,
            "the master keyring that seals every column",
            Key::Inventory("feature/acme/master-key"),
            "the database and its backups must never hold sealed values in clear",
        ),
        Use::new(
            site("acme_server::crypto_uses::TOTP_SECRETS", 14),
            "acme-crypto",
            "hmac.sha256",
            Purpose::Authentication,
            "second-factor codes",
            Key::Data {
                class: "totp-secrets",
                sealed_by: "acme_server::crypto_uses::MASTER_KEY",
            },
            "a code proves the user holds their device",
        ),
        Use::new(
            site("acme_server::crypto_uses::RESULT_KEY", 21),
            "acme-crypto",
            "hkdf.sha256",
            Purpose::KeyDerivation,
            "per-answer digest keys",
            Key::Inventory("feature/acme/handoff"),
            "each answer's digest needs a key of its own",
        ),
        Use::new(
            site("acme_server::crypto_uses::RESULT_DIGEST", 28),
            "acme-crypto",
            "hmac.sha256",
            Purpose::Integrity,
            "an answer's result",
            Key::Derived("acme_server::crypto_uses::RESULT_KEY"),
            "a result's digest must not be computable without that answer's key",
        ),
        Use::new(
            site("acme_auth::crypto_uses::OPERATOR_GRANT", 35),
            "acme-crypto",
            "mldsa.verify",
            Purpose::Authentication,
            "break-glass grants",
            Key::Slot("acme_auth::crypto_uses::OPERATOR_KEY"),
            "the only way in while sign-in is down",
        ),
        Use::new(
            site("acme_auth::crypto_uses::RECOVERY", 42),
            "acme-crypto",
            "mldsa.verify",
            Purpose::Authentication,
            "recovery grants",
            Key::Slot("acme_auth::crypto_uses::RECOVERY_KEY"),
            "an account recovery needs the vendor's signature",
        ),
        Use::new(
            site("acme_server::crypto_uses::CA", 49),
            "acme-crypto",
            "sign.ca",
            Purpose::Signature,
            "host certificates",
            Key::Inventory("fleet/ca"),
            "hosts trust only certificates the fleet's CA signed",
        ),
        Use::new(
            site("acme_server::crypto_uses::SECRETS_TLS", 56),
            "acme-crypto",
            "tls.client",
            Purpose::Transport,
            "the boot-time fetch of the server's secrets",
            Key::Ephemeral,
            "the secrets cross the network",
        )
        .with_fixed_by("RFC 8446"),
    ]
}

fn section() -> Vec<u8> {
    let mut bytes = facade().to_vec().unwrap();
    bytes.extend(legacy().to_vec().unwrap());
    for u in uses() {
        bytes.extend(u.to_vec().unwrap());
    }
    bytes.extend(
        Binding::new(
            "acme_auth::crypto_uses::OPERATOR_KEY",
            "feature/acme/breakglass-operator",
            "acme-server",
            "crates/acme-server/src/crypto_uses.rs",
            70,
        )
        .to_vec()
        .unwrap(),
    );
    bytes
}

fn cbom() -> Cbom {
    Cbom::from_records(decode_section(&section()).unwrap()).unwrap()
}

/// The document a writer would build: one binary's file component, the
/// backend crate as the SBOM lists it, and the assets.
fn document() -> Value {
    let cbom = cbom();
    let mut components: BTreeMap<String, Value> = BTreeMap::new();
    components.insert(
        "pkg:cargo/aws-lc-rs@1.19.0".into(),
        json!({
            "type": "library",
            "bom-ref": "pkg:cargo/aws-lc-rs@1.19.0",
            "name": "aws-lc-rs",
            "version": "1.19.0",
            "purl": "pkg:cargo/aws-lc-rs@1.19.0",
        }),
    );
    components.insert(
        "file:/usr/bin/acme-server".into(),
        json!({"type": "file", "bom-ref": "file:/usr/bin/acme-server", "name": "/usr/bin/acme-server"}),
    );
    components.insert(
        "pkg:cargo/sha1@0.10.6".into(),
        json!({
            "type": "library",
            "bom-ref": "pkg:cargo/sha1@0.10.6",
            "name": "sha1",
            "version": "0.10.6",
            "purl": "pkg:cargo/sha1@0.10.6",
        }),
    );
    let mut assets = Assets::new();
    let binary = Binary::new(
        "file:/usr/bin/acme-server",
        Some(&cbom),
        Scope::Declared,
        Architecture::X86_64,
    )
    .with_dependencies_complete(true);
    let lookup = |name: &str, version: &str| {
        (name == "aws-lc-rs" && version == "1.19.0")
            .then(|| "pkg:cargo/aws-lc-rs@1.19.0".to_owned())
    };
    let properties = assets.add_binary(&binary, &lookup).unwrap();
    assert_eq!(
        properties,
        [
            ("seaworthy:crypto-scope".to_owned(), "declared".to_owned()),
            (
                "seaworthy:crypto-records".to_owned(),
                "format 1; 8 uses; 2 facades".to_owned()
            ),
        ]
    );
    let declaration = Declaration::new(
        "websocket-accept",
        "sha1",
        "SHA-1",
        Purpose::Interoperability,
        "the WebSocket handshake's accept key",
    )
    .with_parents(vec!["tungstenite".into()])
    .with_primitive(Primitive::Hash)
    .with_fixed_by("RFC 6455");
    assets
        .add_declaration(
            "file:/usr/bin/acme-server",
            &declaration,
            "pkg:cargo/sha1@0.10.6",
            Architecture::X86_64,
        )
        .unwrap();
    let mut dependencies: BTreeMap<String, Dependency> = BTreeMap::new();
    let compositions = assets
        .merge_into(&mut components, &mut dependencies)
        .unwrap();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:5b0f6c2e-7d1a-8e2f-9a40-3c6d2b1e0f77",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-18T00:00:00Z",
            "component": {"type": "application", "bom-ref": "artifact", "name": "acme-server"},
        },
        "components": components.into_values().collect::<Vec<_>>(),
        "dependencies": dependencies.iter().map(|(r, d)| d.to_json(r)).collect::<Vec<_>>(),
        "compositions": compositions,
    })
}

fn component<'a>(doc: &'a Value, reference: &str) -> &'a Value {
    doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == reference)
        .unwrap_or_else(|| panic!("no {reference}"))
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

fn depends_on<'a>(doc: &'a Value, reference: &str) -> Vec<&'a str> {
    doc["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == reference)
        .map(|d| {
            d["dependsOn"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

fn provides<'a>(doc: &'a Value, reference: &str) -> Vec<&'a str> {
    doc["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == reference)
        .and_then(|d| d["provides"].as_array())
        .map(|p| p.iter().map(|r| r.as_str().unwrap()).collect())
        .unwrap_or_default()
}

#[test]
fn a_use_is_an_algorithm_asset_with_its_reason_and_key() {
    let doc = document();
    let master = component(&doc, "use:acme_server::crypto_uses::MASTER_KEY");
    assert_eq!(master["type"], "cryptographic-asset");
    assert_eq!(master["name"], "AES-256-GCM");
    assert_eq!(
        master["description"],
        "the database and its backups must never hold sealed values in clear"
    );
    let crypto = &master["cryptoProperties"];
    assert_eq!(crypto["assetType"], "algorithm");
    assert_eq!(crypto["oid"], "2.16.840.1.101.3.4.1.46");
    let algorithm = &crypto["algorithmProperties"];
    assert_eq!(algorithm["primitive"], "ae");
    assert_eq!(algorithm["parameterSetIdentifier"], "256");
    assert_eq!(algorithm["mode"], "gcm");
    assert_eq!(algorithm["executionEnvironment"], "software-plain-ram");
    assert_eq!(algorithm["implementationPlatform"], "x86_64");
    // An in-process module is not validated: no certification level.
    assert_eq!(algorithm["certificationLevel"], json!(["none"]));
    assert_eq!(algorithm["cryptoFunctions"], json!(["encrypt", "decrypt"]));
    assert_eq!(algorithm["classicalSecurityLevel"], 256);
    assert_eq!(algorithm["nistQuantumSecurityLevel"], 5);
    assert_eq!(property(master, "seaworthy:operation"), ["aead.aes256gcm"]);
    assert_eq!(property(master, "seaworthy:facade"), ["acme-crypto 0.4.1"]);
    assert_eq!(property(master, "seaworthy:purpose"), ["confidentiality"]);
    assert_eq!(
        property(master, "seaworthy:protects"),
        ["the master keyring that seals every column"]
    );
    assert_eq!(
        property(master, "seaworthy:key"),
        ["inventory:feature/acme/master-key"]
    );
    assert_eq!(property(master, "seaworthy:fips-approved"), ["true"]);
    assert_eq!(property(master, "seaworthy:crate"), ["acme-server 1.4.0"]);
    assert_eq!(
        master["evidence"]["identity"][0]["methods"][0]["technique"],
        "attestation"
    );
    assert_eq!(
        master["evidence"]["occurrences"],
        json!([{
            "location": "crates/acme-server/src/crypto_uses.rs",
            "line": 7,
            "symbol": "acme_server::crypto_uses::MASTER_KEY",
        }])
    );
    // The key: a 256-bit secret key of the inventory.
    assert_eq!(
        depends_on(&doc, "use:acme_server::crypto_uses::MASTER_KEY"),
        ["key:feature/acme/master-key"]
    );
    let key = component(&doc, "key:feature/acme/master-key");
    assert_eq!(
        key["cryptoProperties"],
        json!({
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "secret-key",
                "id": "feature/acme/master-key",
                "size": 256,
            },
        })
    );
    assert_eq!(property(key, "seaworthy:key-source"), ["inventory"]);
    // The binary depends on every use.
    let binary = depends_on(&doc, "file:/usr/bin/acme-server");
    assert!(
        binary.contains(&"use:acme_server::crypto_uses::MASTER_KEY"),
        "{binary:?}"
    );
}

#[test]
fn keys_follow_their_form() {
    let doc = document();
    // A bound slot: the key id, with the slot it fills.
    let bound = component(&doc, "key:feature/acme/breakglass-operator");
    assert_eq!(property(bound, "seaworthy:key-source"), ["binding"]);
    assert_eq!(
        property(bound, "seaworthy:key-slot"),
        ["acme_auth::crypto_uses::OPERATOR_KEY"]
    );
    assert_eq!(
        bound["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
        "public-key"
    );
    // An unbound slot.
    let unbound = component(&doc, "key-slot:acme_auth::crypto_uses::RECOVERY_KEY");
    assert_eq!(property(unbound, "seaworthy:key-source"), ["slot"]);
    // Data keys: secured by the sealing use, depending on its key.
    let data = component(&doc, "key:data/acme-server/totp-secrets");
    assert_eq!(
        data["cryptoProperties"]["relatedCryptoMaterialProperties"]["securedBy"],
        json!({"mechanism": "Software", "algorithmRef": "use:acme_server::crypto_uses::MASTER_KEY"})
    );
    assert_eq!(
        depends_on(&doc, "key:data/acme-server/totp-secrets"),
        ["key:feature/acme/master-key"]
    );
    // A derived key: the use depends on the use that derives it.
    assert_eq!(
        depends_on(&doc, "use:acme_server::crypto_uses::RESULT_DIGEST"),
        ["use:acme_server::crypto_uses::RESULT_KEY"]
    );
    // An ephemeral key is no asset.
    assert!(depends_on(&doc, "use:acme_server::crypto_uses::SECRETS_TLS").is_empty());
}

#[test]
fn an_operation_that_may_run_several_algorithms_gives_one_asset_each() {
    let doc = document();
    for (algorithm, name) in [("ml-dsa-87", "ML-DSA-87"), ("rsa-4096", "RSA-4096")] {
        let asset = component(
            &doc,
            &format!("use:acme_server::crypto_uses::CA#{algorithm}"),
        );
        assert_eq!(asset["name"], name);
        assert_eq!(
            property(asset, "seaworthy:key-use-policy"),
            ["certificate-authority"]
        );
        assert_eq!(
            depends_on(
                &doc,
                &format!("use:acme_server::crypto_uses::CA#{algorithm}")
            ),
            ["key:fleet/ca"]
        );
    }
    assert_eq!(
        component(&doc, "key:fleet/ca")["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
        "private-key"
    );
}

#[test]
fn a_protocol_names_its_suites_groups_and_their_algorithms() {
    let doc = document();
    let tls = component(&doc, "use:acme_server::crypto_uses::SECRETS_TLS");
    assert_eq!(tls["cryptoProperties"]["assetType"], "protocol");
    assert_eq!(
        tls["cryptoProperties"]["protocolProperties"],
        json!({
            "type": "tls",
            "version": "1.3",
            "cipherSuites": [{
                "name": "TLS_AES_256_GCM_SHA384",
                "algorithms": ["alg:aes-256-gcm", "alg:sha-384"],
                "identifiers": ["0x13,0x02"],
                "tlsGroups": ["X25519MLKEM768"],
                "tlsSignatureSchemes": ["mldsa87"],
            }],
            "relatedCryptographicAssets": [{"type": "algorithm", "ref": "alg:x25519mlkem768"}],
        })
    );
    assert_eq!(property(tls, "seaworthy:fixed-by"), ["RFC 8446"]);
    assert_eq!(property(tls, "seaworthy:protocol-versions"), ["1.3"]);
    for reference in ["alg:aes-256-gcm", "alg:sha-384", "alg:x25519mlkem768"] {
        let algorithm = component(&doc, reference);
        assert_eq!(algorithm["cryptoProperties"]["assetType"], "algorithm");
        assert!(algorithm.get("description").is_none());
    }
}

#[test]
fn the_backend_provides_the_assets_and_carries_the_module() {
    let doc = document();
    let library = component(&doc, "pkg:cargo/aws-lc-rs@1.19.0");
    assert_eq!(property(library, "seaworthy:crypto-library"), ["AWS-LC"]);
    assert_eq!(
        property(library, "seaworthy:crypto-module"),
        ["AWS-LC FIPS 4.2.0"]
    );
    assert_eq!(
        property(library, "seaworthy:crypto-module-fips-build"),
        ["true"]
    );
    assert_eq!(
        property(library, "seaworthy:crypto-module-status"),
        ["in process"]
    );
    assert_eq!(
        property(library, "seaworthy:crypto-module-status-date"),
        ["2026-12-18"]
    );
    assert_eq!(
        library["externalReferences"],
        json!([{
            "type": "certification-report",
            "url": "https://example.com/modules/aws-lc",
            "comment": "AWS-LC FIPS 4.2.0: in process, as of 2026-12-18",
        }])
    );
    let provided = provides(&doc, "pkg:cargo/aws-lc-rs@1.19.0");
    assert!(provided.contains(&"use:acme_server::crypto_uses::MASTER_KEY"));
    assert!(provided.contains(&"alg:x25519mlkem768"));
}

#[test]
fn a_refused_operation_says_so() {
    let mut bytes = facade().to_vec().unwrap();
    bytes.extend(
        Use::new(
            site("acme_server::crypto_uses::LEGACY_SEAL", 80),
            "acme-crypto",
            "aead.caller-nonce",
            Purpose::Confidentiality,
            "an old export format",
            Key::Inventory("feature/acme/export"),
            "older readers need the caller's nonce",
        )
        .to_vec()
        .unwrap(),
    );
    let cbom = Cbom::from_records(decode_section(&bytes).unwrap()).unwrap();
    let mut assets = Assets::new();
    assets
        .add_binary(
            &Binary::new("file:/x", Some(&cbom), Scope::Linked, Architecture::Aarch64),
            &|_, _| None,
        )
        .unwrap();
    let (mut components, mut dependencies) = (BTreeMap::new(), BTreeMap::new());
    assets
        .merge_into(&mut components, &mut dependencies)
        .unwrap();
    let asset = &components["use:acme_server::crypto_uses::LEGACY_SEAL"];
    assert_eq!(property(asset, "seaworthy:fips-refused"), ["true"]);
    assert_eq!(property(asset, "seaworthy:fips-approved"), ["false"]);
    assert_eq!(
        asset["cryptoProperties"]["algorithmProperties"]["implementationPlatform"],
        "armv8-a"
    );
    // A backend the document does not list becomes a library component.
    assert_eq!(
        components["pkg:cargo/aws-lc-rs@1.19.0"]["purl"],
        "pkg:cargo/aws-lc-rs@1.19.0"
    );
}

#[test]
fn the_declared_scope_lists_the_header_and_declarations_are_lower_confidence() {
    let doc = document();
    let op = component(&doc, "op:acme-legacy-crypto/digest.sha256");
    assert_eq!(op["name"], "SHA-256");
    assert!(op.get("description").is_none());
    assert!(property(op, "seaworthy:purpose").is_empty());
    // A facade without a module states nothing about certification.
    assert_eq!(
        op["cryptoProperties"]["algorithmProperties"]["certificationLevel"],
        json!(["unknown"])
    );
    let declared = component(&doc, "declared:websocket-accept");
    assert_eq!(declared["name"], "SHA-1");
    assert_eq!(declared["evidence"]["identity"][0]["confidence"], 0.6);
    assert_eq!(
        declared["evidence"]["identity"][0]["methods"][0]["technique"],
        "manifest-analysis"
    );
    assert_eq!(property(declared, "seaworthy:parents"), ["tungstenite"]);
    assert_eq!(
        provides(&doc, "pkg:cargo/sha1@0.10.6"),
        ["declared:websocket-accept"]
    );
    // Declared entries leave the binary's cryptography incomplete.
    assert_eq!(
        doc["compositions"],
        json!([{"aggregate": "incomplete", "dependencies": ["file:/usr/bin/acme-server"]}])
    );
}

#[test]
fn the_mapping_is_deterministic_and_the_document_is_written_for_a_schema_check() {
    let first = serde_json::to_string_pretty(&document()).unwrap();
    assert_eq!(first, serde_json::to_string_pretty(&document()).unwrap());
    // Records in another order give the same document.
    let mut shuffled = uses();
    shuffled.reverse();
    let mut bytes = legacy().to_vec().unwrap();
    for u in shuffled {
        bytes.extend(u.to_vec().unwrap());
    }
    bytes.extend(facade().to_vec().unwrap());
    let reordered = Cbom::from_records(decode_section(&bytes).unwrap()).unwrap();
    let mut without_binding = cbom();
    without_binding.bindings.clear();
    assert_eq!(reordered, without_binding);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(dir.join("seaworthy-cbom-mapping.cdx.json"), first).unwrap();
}

/// A FIPS build's facade header (a validated module at FIPS 140-3 level 1)
/// and a standard build's, with one use of the same path: a FIPS core beside
/// a standard build's update helper.
fn build_of(fips: bool) -> Cbom {
    const LEVELS: &[seaworthy_cbom::CertificationLevel] =
        &[seaworthy_cbom::CertificationLevel::Fips140v3Level1];
    let module = if fips {
        Module::new("AWS-LC FIPS", "3.0.0")
            .with_fips_build(true)
            .with_certificate(CertificateStatus::Validated)
            .with_certificate_number("4816")
            .with_certification_levels(LEVELS)
    } else {
        Module::new("AWS-LC", "1.66.0").with_certificate(CertificateStatus::None)
    };
    let operations: &[Operation<'static>] = if fips {
        &[Operation::new("aead.aes256gcm", &["aes-256-gcm"])
            .with_functions(CryptoFunctions::of(&[
                CryptoFunction::Encrypt,
                CryptoFunction::Decrypt,
            ]))
            .with_fips(FipsFlags::NONE.with_approved().with_certified())]
    } else {
        &[
            Operation::new("aead.aes256gcm", &["aes-256-gcm"]).with_functions(CryptoFunctions::of(
                &[CryptoFunction::Encrypt, CryptoFunction::Decrypt],
            )),
        ]
    };
    let mut bytes = Header::new(
        Facade::new("acme-crypto", "0.4.1")
            .with_backend("aws-lc-rs", "1.19.0")
            .with_backend_library("AWS-LC")
            .with_module(module)
            .with_uses_on_every_entry_point(),
        &[AES],
        operations,
    )
    .to_vec()
    .unwrap();
    bytes.extend(
        Use::new(
            Site::new(
                "acme-updater",
                "1.0.0",
                "acme_updater::crypto_uses::STAGED",
                "src/crypto_uses.rs",
                9,
                1,
            ),
            "acme-crypto",
            "aead.aes256gcm",
            Purpose::Confidentiality,
            "staged downloads",
            Key::Inventory("feature/acme/staging"),
            "a staged download must not be readable by another account",
        )
        .to_vec()
        .unwrap(),
    );
    Cbom::from_records(decode_section(&bytes).unwrap()).unwrap()
}

#[test]
fn a_fips_core_beside_a_standard_helper_is_two_descriptions_not_a_refusal() {
    let (core, helper) = (build_of(true), build_of(false));
    let core_ref = "file:/opt/acme/lib/libacme_core.so";
    let helper_ref = "file:/opt/acme/AcmeUpdate";
    let mut components: BTreeMap<String, Value> = BTreeMap::new();
    for reference in [core_ref, helper_ref] {
        components.insert(
            reference.into(),
            json!({"type": "file", "bom-ref": reference, "name": &reference[5..]}),
        );
    }
    let mut assets = Assets::new();
    let none = |_: &str, _: &str| None;
    for (reference, cbom) in [(core_ref, &core), (helper_ref, &helper)] {
        assets
            .add_binary(
                &Binary::new(reference, Some(cbom), Scope::Linked, Architecture::X86_64),
                &none,
            )
            .unwrap();
    }
    let mut dependencies: BTreeMap<String, Dependency> = BTreeMap::new();
    let compositions = assets
        .merge_into(&mut components, &mut dependencies)
        .unwrap();
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:5b0f6c2e-7d1a-8e2f-9a40-3c6d2b1e0f78",
        "version": 1,
        "components": components.into_values().collect::<Vec<_>>(),
        "dependencies": dependencies.iter().map(|(r, d)| d.to_json(r)).collect::<Vec<_>>(),
        "compositions": compositions,
    });
    // No unqualified use: each binary has its own.
    assert!(
        doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["bom-ref"] != "use:acme_updater::crypto_uses::STAGED")
    );
    let core_use = component(
        &doc,
        "use:acme_updater::crypto_uses::STAGED@/opt/acme/lib/libacme_core.so",
    );
    let helper_use = component(
        &doc,
        "use:acme_updater::crypto_uses::STAGED@/opt/acme/AcmeUpdate",
    );
    assert_eq!(
        core_use["cryptoProperties"]["algorithmProperties"]["certificationLevel"],
        json!(["fips140-3-l1"])
    );
    assert_eq!(property(core_use, "seaworthy:fips-approved"), ["true"]);
    assert_eq!(
        helper_use["cryptoProperties"]["algorithmProperties"]["certificationLevel"],
        json!(["none"])
    );
    assert_eq!(property(helper_use, "seaworthy:fips-approved"), ["false"]);
    // Each binary depends on its own; both on the one key.
    assert_eq!(
        depends_on(&doc, core_ref),
        ["use:acme_updater::crypto_uses::STAGED@/opt/acme/lib/libacme_core.so"]
    );
    assert_eq!(
        depends_on(&doc, helper_ref),
        ["use:acme_updater::crypto_uses::STAGED@/opt/acme/AcmeUpdate"]
    );
    for variant in [
        "use:acme_updater::crypto_uses::STAGED@/opt/acme/lib/libacme_core.so",
        "use:acme_updater::crypto_uses::STAGED@/opt/acme/AcmeUpdate",
    ] {
        assert_eq!(depends_on(&doc, variant), ["key:feature/acme/staging"]);
    }
    // The backend: what both say, and provides both; the module on each
    // binary.
    let library = component(&doc, "pkg:cargo/aws-lc-rs@1.19.0");
    assert_eq!(property(library, "seaworthy:crypto-library"), ["AWS-LC"]);
    assert!(property(library, "seaworthy:crypto-module").is_empty());
    assert_eq!(provides(&doc, "pkg:cargo/aws-lc-rs@1.19.0").len(), 2);
    let core_file = component(&doc, core_ref);
    assert_eq!(
        property(core_file, "seaworthy:crypto-module"),
        ["AWS-LC FIPS 3.0.0"]
    );
    assert_eq!(
        property(core_file, "seaworthy:crypto-module-fips-build"),
        ["true"]
    );
    assert_eq!(
        property(core_file, "seaworthy:crypto-module-certification-level"),
        ["fips140-3-l1"]
    );
    let helper_file = component(&doc, helper_ref);
    assert_eq!(
        property(helper_file, "seaworthy:crypto-module"),
        ["AWS-LC 1.66.0"]
    );
    assert_eq!(
        property(helper_file, "seaworthy:crypto-module-fips-build"),
        ["false"]
    );
    // The same records in two binaries stay one asset.
    let mut same = Assets::new();
    for reference in [core_ref, helper_ref] {
        same.add_binary(
            &Binary::new(reference, Some(&core), Scope::Linked, Architecture::X86_64),
            &none,
        )
        .unwrap();
    }
    let (mut c, mut d) = (BTreeMap::new(), BTreeMap::new());
    for reference in [core_ref, helper_ref] {
        c.insert(
            reference.to_owned(),
            json!({"type": "file", "bom-ref": reference}),
        );
    }
    same.merge_into(&mut c, &mut d).unwrap();
    assert!(c.contains_key("use:acme_updater::crypto_uses::STAGED"));
    assert_eq!(c.keys().filter(|k| k.starts_with("use:")).count(), 1);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(
        dir.join("seaworthy-cbom-two-builds.cdx.json"),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .unwrap();
}

#[test]
fn a_binary_that_contradicts_itself_is_an_error() {
    // Two facades in one binary state one algorithm id differently: their
    // protocols' `alg:aes-256-gcm` cannot be both.
    let facade = |name: &'static str, aes: Algorithm<'static>| {
        const SUITE: &[CipherSuite<'static>] = &[CipherSuite::new(
            "TLS_AES_256_GCM_SHA384",
            "0x13,0x02",
            &["aes-256-gcm"],
        )];
        let algorithms = Vec::leak(vec![
            aes,
            Algorithm::protocol("tls", "TLS", ProtocolType::Tls).with_cipher_suites(SUITE),
        ]);
        let mut bytes = Header::new(
            Facade::new(name, "1.0.0").with_uses_on_every_entry_point(),
            algorithms,
            &[Operation::new("tls.client", &["tls"])],
        )
        .to_vec()
        .unwrap();
        let path: &'static str = format!("{name}::crypto_uses::FETCH").leak();
        bytes.extend(
            Use::new(
                Site::new(name, "1.0.0", path, "src/crypto_uses.rs", 1, 1),
                name,
                "tls.client",
                Purpose::Transport,
                "a fetch",
                Key::Ephemeral,
                "it crosses the network",
            )
            .to_vec()
            .unwrap(),
        );
        bytes
    };
    let bytes = [
        facade("acme-a", AES),
        facade(
            "acme-b",
            Algorithm::new("aes-256-gcm", "AES-GCM-256", Primitive::Ae),
        ),
    ]
    .concat();
    let cbom = Cbom::from_records(decode_section(&bytes).unwrap()).unwrap();
    let mut assets = Assets::new();
    assert_eq!(
        assets
            .add_binary(
                &Binary::new("file:/x", Some(&cbom), Scope::Linked, Architecture::X86_64),
                &|_, _| None
            )
            .unwrap_err(),
        MappingError::Conflict("alg:aes-256-gcm".into())
    );
    // A binary without records: its scope, nothing else.
    let mut empty = Assets::new();
    assert_eq!(
        empty
            .add_binary(
                &Binary::new("file:/d", None, Scope::None, Architecture::X86_64),
                &|_, _| None
            )
            .unwrap(),
        [("seaworthy:crypto-scope".to_owned(), "none".to_owned())]
    );
    assert!(empty.is_empty());
}
