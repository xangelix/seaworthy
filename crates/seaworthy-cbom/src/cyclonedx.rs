//! The CycloneDX 1.7 mapping: a binary's records as `cryptographic-asset`
//! components of the document that already lists its files and crates.
//!
//! [`Assets`] collects what each binary of a document contributes and
//! [`Assets::merge_into`] adds it to the document's components and
//! dependencies:
//!
//! | Records | CycloneDX |
//! | --- | --- |
//! | A use | a `cryptographic-asset`, bom-ref `use:<path>` (one per algorithm, `use:<path>#<id>`, when its operation may run several), `assetType` `algorithm` (or `protocol`), its `description` the reason; the algorithm's facts from the facade's header; `executionEnvironment` `software-plain-ram`, `implementationPlatform` from the binary's architecture; the properties `seaworthy:operation`, `seaworthy:facade`, `seaworthy:purpose`, `seaworthy:protects`, `seaworthy:key`, `seaworthy:fixed-by`, `seaworthy:fips-approved`, `seaworthy:crate`; `evidence.identity` by `attestation` and `evidence.occurrences` at its definition |
//! | A protocol | `protocolProperties`: `type`, `version` (when it has one), `cipherSuites` (their algorithms' refs, IANA identifiers, and for TLS, DTLS and QUIC `tlsGroups` and `tlsSignatureSchemes`), the groups as `relatedCryptographicAssets`; every algorithm a suite or group names as an `alg:<id>` asset, once |
//! | The certificate | `certificationLevel`: the levels a validated certificate states (`fips140-3-l1`, …) for an operation it lists in the module's FIPS build; `none` for a standard build, a module without a certificate or one in process, and an operation the certificate does not list; `unknown` where the facade states nothing, or a validated certificate without its level |
//! | The backend | a `library` component (the document's own when it lists the crate), which `provides` every asset its facades' records give, with the module's properties and its certificate as a `certification-report` reference |
//! | A key | a `related-crypto-material` asset: `key:<id>` (inventory, or a slot the binary binds), `key-slot:<path>` (an unbound slot), `key:data/<crate>/<class>` (`securedBy` the sealing use); `seaworthy:key-source`; its `type` and `size` where the operations fix them. Each use `dependsOn` its key, a derived one the use it derives from |
//! | The binary | its component `dependsOn` every asset; the properties `seaworthy:crypto-scope` and `seaworthy:crypto-records` |
//! | The `declared` scope | one asset per operation of the header, `op:<facade>/<id>` |
//! | Completeness | a `compositions` entry per binary: `complete` when its records are present, the caller lists its other dependencies completely and nothing is declared beside them; `incomplete` otherwise |
//!
//! A third-party crate's cryptography declared in a reviewed file
//! ([`Declaration`]) becomes `declared:<id>`, by `manifest-analysis` at
//! confidence 0.6, which its crate's component `provides`.
//!
//! Every list is sorted, so the same records give the same bytes. A bom-ref
//! two binaries give different contents is an error ([`MappingError`]),
//! never a silent choice.

use alloc::borrow::ToOwned as _;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;

use serde_json::{Map, Value, json};

use crate::decode::{AlgorithmRecord, Cbom, FacadeHeader, KeyRecord, OperationRecord, UseRecord};
use crate::model::{CertificateStatus, CryptoFunction, CryptoFunctions, Primitive, ProtocolType};
use crate::{Architecture, FORMAT_MAJOR, Purpose, Scope};

/// The CycloneDX version the mapping writes.
pub const SPEC_VERSION: &str = "1.7";

/// CycloneDX's `implementationPlatform` for an architecture.
#[must_use]
pub const fn implementation_platform(architecture: Architecture) -> &'static str {
    match architecture {
        Architecture::X86 => "x86_32",
        Architecture::X86_64 => "x86_64",
        Architecture::Arm => "armv7-a",
        Architecture::Aarch64 => "armv8-a",
        Architecture::PowerPc64 => "ppc64",
        Architecture::PowerPc64Le => "ppc64le",
        Architecture::S390x => "s390x",
        Architecture::Wasm => "generic",
        Architecture::RiscV64 | Architecture::Other => "other",
    }
}

/// `text` percent-encoded as a purl component: everything but
/// `A-Z a-z 0-9 . - _ ~`.
fn purl_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A bom-ref given two different contents.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MappingError {
    /// The bom-ref, which two binaries (or two of one binary's facades)
    /// describe differently: one document cannot hold both.
    Conflict(String),
}

impl core::fmt::Display for MappingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Conflict(reference) => write!(
                f,
                "{reference} is described differently by two binaries of one document"
            ),
        }
    }
}

impl core::error::Error for MappingError {}

/// A binary of the document.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Binary<'a> {
    /// The bom-ref of the binary's component (`file:<install path>`).
    pub bom_ref: &'a str,
    /// Its records, `None` when it has none.
    pub cbom: Option<&'a Cbom>,
    /// Their scope ([`Scope::None`] without records).
    pub scope: Scope,
    /// Its architecture.
    pub architecture: Architecture,
    /// Whether the document lists the binary's other dependencies (its
    /// crates) completely: what decides whether its composition is
    /// `complete`.
    pub dependencies_complete: bool,
}

impl<'a> Binary<'a> {
    /// The binary `bom_ref` with records `cbom` of `scope`, built for
    /// `architecture`; its other dependencies not known to be complete.
    #[must_use]
    pub const fn new(
        bom_ref: &'a str,
        cbom: Option<&'a Cbom>,
        scope: Scope,
        architecture: Architecture,
    ) -> Self {
        Self {
            bom_ref,
            cbom,
            scope,
            architecture,
            dependencies_complete: false,
        }
    }

    /// The binary, with the document listing its other dependencies
    /// completely (its crates, from `cargo auditable`).
    #[must_use]
    pub const fn with_dependencies_complete(mut self, complete: bool) -> Self {
        self.dependencies_complete = complete;
        self
    }
}

/// A third-party crate's cryptography, declared in a reviewed file beside
/// the workspace's dependency policy: what the binary's records cannot
/// state, because the crate does it without the facade.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Declaration {
    /// The entry's id, unique in its file: the asset is `declared:<id>`.
    pub id: String,
    /// The crate that does the cryptography.
    pub crate_name: String,
    /// The crates allowed to bring it in.
    pub parents: Vec<String>,
    /// The algorithm's name (`SHA-1`).
    pub algorithm: String,
    /// Its primitive.
    pub primitive: Option<Primitive>,
    /// What it is for.
    pub purpose: Purpose,
    /// The external specification that fixes it.
    pub fixed_by: Option<String>,
    /// Whether the binary reaches it.
    pub reached: bool,
    /// Why it is there.
    pub reason: String,
}

impl Declaration {
    /// The entry `id`: the crate `crate_name` runs `algorithm` for
    /// `purpose`, because of `reason`; reached, no parents, primitive or
    /// specification stated.
    #[must_use]
    pub fn new(
        id: &str,
        crate_name: &str,
        algorithm: &str,
        purpose: Purpose,
        reason: &str,
    ) -> Self {
        Self {
            id: id.to_owned(),
            crate_name: crate_name.to_owned(),
            parents: Vec::new(),
            algorithm: algorithm.to_owned(),
            primitive: None,
            purpose,
            fixed_by: None,
            reached: true,
            reason: reason.to_owned(),
        }
    }

    /// The entry, with the crates allowed to bring the crate in.
    #[must_use]
    pub fn with_parents(mut self, parents: Vec<String>) -> Self {
        self.parents = parents;
        self
    }

    /// The entry, with the algorithm's primitive.
    #[must_use]
    pub fn with_primitive(mut self, primitive: Primitive) -> Self {
        self.primitive = Some(primitive);
        self
    }

    /// The entry, naming the external specification that fixes it.
    #[must_use]
    pub fn with_fixed_by(mut self, fixed_by: &str) -> Self {
        self.fixed_by = Some(fixed_by.to_owned());
        self
    }

    /// The entry, saying whether the binary reaches the code.
    #[must_use]
    pub fn with_reached(mut self, reached: bool) -> Self {
        self.reached = reached;
        self
    }
}

/// A dependency entry: what a component depends on and what it provides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dependency {
    /// `dependsOn`.
    pub depends_on: BTreeSet<String>,
    /// `provides`.
    pub provides: BTreeSet<String>,
}

impl Dependency {
    /// The entry for `reference`, as CycloneDX JSON (`provides` only when
    /// not empty).
    #[must_use]
    pub fn to_json(&self, reference: &str) -> Value {
        let mut entry = Map::new();
        entry.insert("ref".to_owned(), Value::String(reference.to_owned()));
        entry.insert(
            "dependsOn".to_owned(),
            Value::Array(self.depends_on.iter().cloned().map(Value::String).collect()),
        );
        if !self.provides.is_empty() {
            entry.insert(
                "provides".to_owned(),
                Value::Array(self.provides.iter().cloned().map(Value::String).collect()),
            );
        }
        Value::Object(entry)
    }
}

/// What the records say about a key, gathered over every use of it.
#[derive(Default)]
struct KeyFacts {
    name: String,
    id: Option<String>,
    sources: BTreeSet<&'static str>,
    slots: BTreeSet<String>,
    types: BTreeSet<&'static str>,
    sizes: BTreeSet<u64>,
    sealed_by: BTreeSet<String>,
}

/// What the records say about a backend crate.
#[derive(Default)]
struct LibraryFacts {
    name: String,
    version: String,
    properties: BTreeMap<String, String>,
    references: BTreeSet<(String, String)>,
}

/// The cryptographic assets of a document's binaries, collected binary by
/// binary.
#[derive(Default)]
pub struct Assets {
    components: BTreeMap<String, Value>,
    keys: BTreeMap<String, KeyFacts>,
    dependencies: BTreeMap<String, Dependency>,
    libraries: BTreeMap<String, LibraryFacts>,
    compositions: BTreeMap<String, &'static str>,
}

fn properties(pairs: &BTreeSet<(String, String)>) -> Value {
    Value::Array(
        pairs
            .iter()
            .map(|(name, value)| json!({"name": name, "value": value}))
            .collect(),
    )
}

fn property(set: &mut BTreeSet<(String, String)>, name: &str, value: impl Into<String>) {
    set.insert((name.to_owned(), value.into()));
}

/// CycloneDX's `certificationLevel` for an operation of a facade: the
/// levels the module's validated certificate states, where the certificate
/// lists the operation and this is the module's FIPS build.
fn certification(header: &FacadeHeader, operation: Option<&OperationRecord>) -> Vec<&'static str> {
    let Some(module) = &header.facade.module else {
        return vec!["unknown"];
    };
    if !module.fips_build {
        return vec!["none"];
    }
    match module.certificate {
        CertificateStatus::None | CertificateStatus::InProcess => vec!["none"],
        CertificateStatus::Validated if operation.is_some_and(|o| o.fips.certified()) => {
            if module.certification_levels.is_empty() {
                // A validated certificate whose level the facade does not
                // state.
                vec!["unknown"]
            } else {
                module
                    .certification_levels
                    .iter()
                    .map(|level| level.name())
                    .collect()
            }
        }
        CertificateStatus::Validated => vec!["none"],
        _ => vec!["unknown"],
    }
}

/// The key a use's operation fixes the kind of, from its algorithm's
/// primitive and the operation's functions.
fn key_type(primitive: Option<Primitive>, functions: CryptoFunctions) -> Option<&'static str> {
    let has = |f| functions.contains(f);
    match primitive? {
        Primitive::Ae
        | Primitive::BlockCipher
        | Primitive::StreamCipher
        | Primitive::Mac
        | Primitive::KeyWrap => Some("secret-key"),
        Primitive::Signature if has(CryptoFunction::Sign) || has(CryptoFunction::Keygen) => {
            Some("private-key")
        }
        Primitive::Signature if has(CryptoFunction::Verify) => Some("public-key"),
        Primitive::Kem if has(CryptoFunction::Decapsulate) || has(CryptoFunction::Keygen) => {
            Some("private-key")
        }
        Primitive::Kem if has(CryptoFunction::Encapsulate) => Some("public-key"),
        Primitive::Pke if has(CryptoFunction::Decrypt) || has(CryptoFunction::Keygen) => {
            Some("private-key")
        }
        Primitive::Pke if has(CryptoFunction::Encrypt) => Some("public-key"),
        _ => None,
    }
}

/// A secret key's size where the algorithm's parameter set is it (a
/// cipher's key length).
fn key_size(algorithm: &AlgorithmRecord) -> Option<u64> {
    match algorithm.primitive? {
        Primitive::Ae | Primitive::BlockCipher | Primitive::StreamCipher | Primitive::KeyWrap => {
            algorithm.parameter_set.as_deref()?.parse().ok()
        }
        _ => None,
    }
}

fn algorithm_properties(
    algorithm: &AlgorithmRecord,
    header: &FacadeHeader,
    operation: Option<&OperationRecord>,
    architecture: Architecture,
) -> Value {
    let mut p = Map::new();
    if let Some(primitive) = algorithm.primitive {
        p.insert("primitive".into(), json!(primitive.name()));
    }
    if let Some(v) = &algorithm.parameter_set {
        p.insert("parameterSetIdentifier".into(), json!(v));
    }
    if let Some(v) = &algorithm.curve {
        p.insert("curve".into(), json!(v));
    }
    p.insert("executionEnvironment".into(), json!("software-plain-ram"));
    p.insert(
        "implementationPlatform".into(),
        json!(implementation_platform(architecture)),
    );
    if let Some(operation) = operation {
        p.insert(
            "certificationLevel".into(),
            json!(certification(header, Some(operation))),
        );
    }
    if let Some(v) = algorithm.mode {
        p.insert("mode".into(), json!(v.name()));
    }
    if let Some(v) = algorithm.padding {
        p.insert("padding".into(), json!(v.name()));
    }
    if let Some(operation) = operation
        && !operation.functions.is_empty()
    {
        let functions: Vec<&str> = operation
            .functions
            .iter()
            .map(CryptoFunction::name)
            .collect();
        p.insert("cryptoFunctions".into(), json!(functions));
    }
    if let Some(v) = algorithm.classical_bits {
        p.insert("classicalSecurityLevel".into(), json!(v));
    }
    if let Some(v) = algorithm.quantum_level {
        p.insert("nistQuantumSecurityLevel".into(), json!(v));
    }
    Value::Object(p)
}

fn protocol_properties(
    algorithm: &AlgorithmRecord,
    header: &FacadeHeader,
    extra: &mut BTreeSet<(String, String)>,
) -> Value {
    let mut p = Map::new();
    let Some(protocol) = &algorithm.protocol else {
        return Value::Object(p);
    };
    p.insert("type".into(), json!(protocol.kind.name()));
    if let [version] = protocol.versions.as_slice() {
        p.insert("version".into(), json!(version));
    }
    if !protocol.versions.is_empty() {
        property(
            extra,
            "seaworthy:protocol-versions",
            protocol.versions.join(", "),
        );
    }
    let tls_like = matches!(
        protocol.kind,
        ProtocolType::Tls | ProtocolType::Dtls | ProtocolType::Quic
    );
    let group_names: Vec<&str> = protocol
        .groups
        .iter()
        .filter_map(|id| header.algorithm(id).map(|a| a.name.as_str()))
        .collect();
    if !protocol.suites.is_empty() {
        let suites: Vec<Value> = protocol
            .suites
            .iter()
            .map(|suite| {
                let mut s = Map::new();
                s.insert("name".into(), json!(suite.name));
                let refs: Vec<String> = suite
                    .algorithms
                    .iter()
                    .map(|id| format!("alg:{id}"))
                    .collect();
                s.insert("algorithms".into(), json!(refs));
                s.insert("identifiers".into(), json!([suite.identifier]));
                if tls_like && !group_names.is_empty() {
                    s.insert("tlsGroups".into(), json!(group_names));
                }
                if tls_like && !protocol.signature_algorithms.is_empty() {
                    s.insert(
                        "tlsSignatureSchemes".into(),
                        json!(protocol.signature_algorithms),
                    );
                }
                Value::Object(s)
            })
            .collect();
        p.insert("cipherSuites".into(), Value::Array(suites));
    }
    if !(tls_like && !protocol.suites.is_empty()) && !protocol.signature_algorithms.is_empty() {
        property(
            extra,
            "seaworthy:signature-algorithms",
            protocol.signature_algorithms.join(", "),
        );
    }
    if !protocol.groups.is_empty() {
        let related: Vec<Value> = protocol
            .groups
            .iter()
            .map(|id| json!({"type": "algorithm", "ref": format!("alg:{id}")}))
            .collect();
        p.insert("relatedCryptographicAssets".into(), Value::Array(related));
    }
    Value::Object(p)
}

/// What an asset describes: one algorithm of a facade's header, run by an
/// operation (none for a protocol's `alg:` asset), on an architecture.
struct Described<'a> {
    reference: &'a str,
    algorithm: &'a AlgorithmRecord,
    header: &'a FacadeHeader,
    operation: Option<&'a OperationRecord>,
    architecture: Architecture,
}

/// A use's (or a declared operation's, or a protocol algorithm's) asset.
fn asset(
    of: &Described<'_>,
    description: Option<&str>,
    mut extra: BTreeSet<(String, String)>,
    evidence: Value,
) -> Value {
    let Described {
        reference,
        algorithm,
        header,
        operation,
        architecture,
    } = *of;
    let mut crypto = Map::new();
    if algorithm.protocol.is_some() {
        crypto.insert("assetType".into(), json!("protocol"));
        crypto.insert(
            "protocolProperties".into(),
            protocol_properties(algorithm, header, &mut extra),
        );
    } else {
        crypto.insert("assetType".into(), json!("algorithm"));
        crypto.insert(
            "algorithmProperties".into(),
            algorithm_properties(algorithm, header, operation, architecture),
        );
    }
    if let Some(oid) = &algorithm.oid {
        crypto.insert("oid".into(), json!(oid));
    }
    let mut component = Map::new();
    component.insert("type".into(), json!("cryptographic-asset"));
    component.insert("bom-ref".into(), json!(reference));
    component.insert("name".into(), json!(algorithm.name));
    if let Some(description) = description {
        component.insert("description".into(), json!(description));
    }
    component.insert("cryptoProperties".into(), Value::Object(crypto));
    if !extra.is_empty() {
        component.insert("properties".into(), properties(&extra));
    }
    if !evidence.is_null() {
        component.insert("evidence".into(), evidence);
    }
    Value::Object(component)
}

fn facade_label(header: &FacadeHeader) -> String {
    format!("{} {}", header.facade.name, header.facade.version)
}

fn operation_properties(
    set: &mut BTreeSet<(String, String)>,
    header: &FacadeHeader,
    operation: &OperationRecord,
) {
    property(set, "seaworthy:facade", facade_label(header));
    property(set, "seaworthy:operation", operation.id.clone());
    property(
        set,
        "seaworthy:fips-approved",
        operation.fips.approved().to_string(),
    );
    if operation.fips.refused() {
        property(set, "seaworthy:fips-refused", "true");
    }
    if let Some(condition) = &operation.condition {
        property(set, "seaworthy:fips-condition", condition.clone());
    }
    if let Some(policy) = &operation.key_use_policy {
        property(set, "seaworthy:key-use-policy", policy.clone());
    }
}

/// The text of a use's key reference (`seaworthy:key`).
fn key_text(key: &KeyRecord) -> String {
    match key {
        KeyRecord::None => "none".to_owned(),
        KeyRecord::Ephemeral => "ephemeral".to_owned(),
        KeyRecord::Inventory(id) => format!("inventory:{id}"),
        KeyRecord::Slot(path) => format!("slot:{path}"),
        KeyRecord::Data { class, .. } => format!("data:{class}"),
        KeyRecord::Derived(path) => format!("derived:{path}"),
        // A form a later version adds: its name, which says what it is.
        #[allow(unreachable_patterns, reason = "KeyRecord is non-exhaustive")]
        other => other.form().name().to_owned(),
    }
}

/// The bom-refs of a use's assets: one, or one per algorithm its operation
/// may run.
fn use_refs(u: &UseRecord, operation: &OperationRecord) -> Vec<String> {
    match operation.runs.as_slice() {
        [_] => alloc::vec![format!("use:{}", u.path)],
        runs => runs
            .iter()
            .map(|id| format!("use:{}#{id}", u.path))
            .collect(),
    }
}

impl Assets {
    /// No assets yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, reference: &str, component: Value) -> Result<(), MappingError> {
        match self.components.get(reference) {
            Some(existing) if *existing != component => {
                Err(MappingError::Conflict(reference.to_owned()))
            }
            Some(_) => Ok(()),
            None => {
                self.components.insert(reference.to_owned(), component);
                Ok(())
            }
        }
    }

    fn depends(&mut self, from: &str, on: &str) {
        self.dependencies
            .entry(from.to_owned())
            .or_default()
            .depends_on
            .insert(on.to_owned());
    }

    fn key(&mut self, reference: &str, name: &str) -> &mut KeyFacts {
        let facts = self.keys.entry(reference.to_owned()).or_default();
        if facts.name.is_empty() {
            name.clone_into(&mut facts.name);
        }
        facts
    }

    /// The bom-ref of the key a use runs under, recording what the use
    /// says about it; `None` for a keyless or ephemeral use, and for a
    /// derived one (which depends on a use instead).
    fn use_key(
        &mut self,
        cbom: &Cbom,
        u: &UseRecord,
        algorithm: &AlgorithmRecord,
        operation: &OperationRecord,
        depth: u8,
    ) -> Option<String> {
        let kind = key_type(algorithm.primitive, operation.functions);
        let size = if kind == Some("secret-key") {
            key_size(algorithm)
        } else {
            None
        };
        let (reference, name, source, id, slot) = match &u.key {
            KeyRecord::Inventory(id) => (
                format!("key:{id}"),
                id.clone(),
                "inventory",
                Some(id.clone()),
                None,
            ),
            KeyRecord::Slot(path) => match cbom.binding(path) {
                Some(binding) => (
                    format!("key:{}", binding.key_id),
                    binding.key_id.clone(),
                    "binding",
                    Some(binding.key_id.clone()),
                    Some(path.clone()),
                ),
                None => (format!("key-slot:{path}"), path.clone(), "slot", None, None),
            },
            KeyRecord::Data { class, sealed_by } => {
                let reference = format!("key:data/{}/{class}", u.crate_name);
                // The sealing use, when this binary carries it: the data
                // keys are secured by it and depend on its key.
                let sealing = cbom.uses.iter().find(|s| &s.path == sealed_by);
                let sealing_key = sealing.and_then(|s| {
                    let (header, op) = cbom.operation_of(s)?;
                    let alg = header.algorithm(op.runs.first()?)?;
                    if depth > 0 {
                        return None;
                    }
                    self.use_key(cbom, s, alg, op, depth.saturating_add(1))
                });
                let sealing_ref = sealing.and_then(|s| {
                    let (_, op) = cbom.operation_of(s)?;
                    use_refs(s, op).into_iter().next()
                });
                let facts = self.key(&reference, class);
                facts.sources.insert("data");
                if let Some(sealing_ref) = sealing_ref {
                    facts.sealed_by.insert(sealing_ref);
                }
                if let Some(sealing_key) = sealing_key {
                    self.depends(&reference, &sealing_key);
                }
                return Some(reference);
            }
            _ => return None,
        };
        let facts = self.key(&reference, &name);
        facts.sources.insert(source);
        if let Some(id) = id {
            facts.id = Some(id);
        }
        if let Some(slot) = slot {
            facts.slots.insert(slot);
        }
        if let Some(kind) = kind {
            facts.types.insert(kind);
        }
        if let Some(size) = size {
            facts.sizes.insert(size);
        }
        Some(reference)
    }

    fn library(
        &mut self,
        header: &FacadeHeader,
        library_ref: &dyn Fn(&str, &str) -> Option<String>,
        provided: &[String],
    ) -> Result<(), MappingError> {
        let Some(backend) = &header.facade.backend else {
            return Ok(());
        };
        let reference = library_ref(&backend.name, &backend.version).unwrap_or_else(|| {
            format!(
                "pkg:cargo/{}@{}",
                purl_component(&backend.name),
                purl_component(&backend.version)
            )
        });
        let facts = self.libraries.entry(reference.clone()).or_default();
        backend.name.clone_into(&mut facts.name);
        backend.version.clone_into(&mut facts.version);
        let mut stated: Vec<(&str, String)> = Vec::new();
        if let Some(library) = &backend.library {
            stated.push(("seaworthy:crypto-library", library.clone()));
        }
        if let Some(module) = &header.facade.module {
            stated.push((
                "seaworthy:crypto-module",
                format!("{} {}", module.name, module.version),
            ));
            stated.push((
                "seaworthy:crypto-module-fips-build",
                module.fips_build.to_string(),
            ));
            stated.push((
                "seaworthy:crypto-module-status",
                module.certificate.name().to_owned(),
            ));
            if let Some(number) = &module.certificate_number {
                stated.push(("seaworthy:crypto-module-certificate", number.clone()));
            }
            if let Some(date) = &module.certificate_date {
                stated.push(("seaworthy:crypto-module-status-date", date.clone()));
            }
            if let Some(prefix) = &module.symbol_prefix {
                stated.push(("seaworthy:crypto-module-symbol-prefix", prefix.clone()));
            }
            if !module.certification_levels.is_empty() {
                let levels: Vec<&str> = module
                    .certification_levels
                    .iter()
                    .map(|l| l.name())
                    .collect();
                stated.push((
                    "seaworthy:crypto-module-certification-level",
                    levels.join(", "),
                ));
            }
            if let Some(url) = &module.certificate_url {
                let mut comment = format!(
                    "{} {}: {}",
                    module.name,
                    module.version,
                    module.certificate.name()
                );
                if let Some(number) = &module.certificate_number {
                    comment.push_str(&format!(", certificate {number}"));
                }
                if let Some(date) = &module.certificate_date {
                    comment.push_str(&format!(", as of {date}"));
                }
                facts.references.insert((url.clone(), comment));
            }
        }
        for (name, value) in stated {
            match facts.properties.get(name) {
                Some(existing) if *existing != value => {
                    return Err(MappingError::Conflict(reference));
                }
                Some(_) => {}
                None => {
                    facts.properties.insert(name.to_owned(), value);
                }
            }
        }
        let entry = self.dependencies.entry(reference).or_default();
        entry.provides.extend(provided.iter().cloned());
        Ok(())
    }

    /// Adds one binary's assets; returns the properties for its component
    /// (`seaworthy:crypto-scope`, and `seaworthy:crypto-records` when it has
    /// records). `library_ref` names the document's component for a backend
    /// crate (its name and version), when the document lists it.
    ///
    /// # Errors
    /// [`MappingError::Conflict`] when an asset this binary gives is
    /// already in the collection with other contents.
    pub fn add_binary(
        &mut self,
        binary: &Binary<'_>,
        library_ref: &dyn Fn(&str, &str) -> Option<String>,
    ) -> Result<Vec<(String, String)>, MappingError> {
        let mut out = alloc::vec![(
            "seaworthy:crypto-scope".to_owned(),
            binary.scope.name().to_owned()
        )];
        let Some(cbom) = binary.cbom else {
            return Ok(out);
        };
        out.push((
            "seaworthy:crypto-records".to_owned(),
            format!(
                "format {FORMAT_MAJOR}; {} uses; {} facades",
                cbom.uses.len(),
                cbom.facades.len()
            ),
        ));
        let architecture = binary.architecture;
        let mut provided: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for u in &cbom.uses {
            let Some((header, operation)) = cbom.operation_of(u) else {
                continue;
            };
            let refs = use_refs(u, operation);
            for (reference, id) in refs.iter().zip(&operation.runs) {
                let Some(algorithm) = header.algorithm(id) else {
                    continue;
                };
                let mut extra = BTreeSet::new();
                operation_properties(&mut extra, header, operation);
                property(&mut extra, "seaworthy:purpose", u.purpose.name.clone());
                property(&mut extra, "seaworthy:protects", u.protects.clone());
                property(&mut extra, "seaworthy:key", key_text(&u.key));
                property(
                    &mut extra,
                    "seaworthy:crate",
                    format!("{} {}", u.crate_name, u.crate_version),
                );
                if let Some(fixed_by) = &u.fixed_by {
                    property(&mut extra, "seaworthy:fixed-by", fixed_by.clone());
                }
                let evidence = json!({
                    "identity": [{
                        "field": "name",
                        "confidence": 1.0,
                        "methods": [{
                            "technique": "attestation",
                            "confidence": 1.0,
                            "value": format!("crypto-use record, format {FORMAT_MAJOR}"),
                        }],
                    }],
                    "occurrences": [{
                        "location": u.file,
                        "line": u.line,
                        "symbol": u.path,
                    }],
                });
                let of = Described {
                    reference,
                    algorithm,
                    header,
                    operation: Some(operation),
                    architecture,
                };
                let component = asset(&of, Some(&u.reason), extra, evidence);
                self.insert(reference, component)?;
                self.depends(binary.bom_ref, reference);
                provided
                    .entry(header.facade.name.clone())
                    .or_default()
                    .push(reference.clone());
                self.protocol_algorithms(header, algorithm, architecture, &mut provided)?;
                match &u.key {
                    KeyRecord::Derived(path) => {
                        if let Some(from) = cbom.uses.iter().find(|d| &d.path == path)
                            && let Some((_, from_operation)) = cbom.operation_of(from)
                        {
                            for target in use_refs(from, from_operation) {
                                self.depends(reference, &target);
                            }
                        }
                    }
                    _ => {
                        if let Some(key) = self.use_key(cbom, u, algorithm, operation, 0) {
                            self.depends(reference, &key);
                        }
                    }
                }
            }
        }
        for header in &cbom.facades {
            if header.facade.uses_on_every_entry_point {
                continue;
            }
            // The declared scope: every operation of the header.
            for operation in &header.operations {
                let many = operation.runs.len() > 1;
                for id in &operation.runs {
                    let Some(algorithm) = header.algorithm(id) else {
                        continue;
                    };
                    let reference = if many {
                        format!("op:{}/{}#{id}", header.facade.name, operation.id)
                    } else {
                        format!("op:{}/{}", header.facade.name, operation.id)
                    };
                    let mut extra = BTreeSet::new();
                    operation_properties(&mut extra, header, operation);
                    let evidence = json!({
                        "identity": [{
                            "field": "name",
                            "confidence": 1.0,
                            "methods": [{
                                "technique": "attestation",
                                "confidence": 1.0,
                                "value": format!(
                                    "crypto-use header, format {FORMAT_MAJOR}: an operation of a facade that does not take a use at every entry point"
                                ),
                            }],
                        }],
                    });
                    let of = Described {
                        reference: &reference,
                        algorithm,
                        header,
                        operation: Some(operation),
                        architecture,
                    };
                    let component = asset(&of, None, extra, evidence);
                    self.insert(&reference, component)?;
                    self.depends(binary.bom_ref, &reference);
                    provided
                        .entry(header.facade.name.clone())
                        .or_default()
                        .push(reference.clone());
                    self.protocol_algorithms(header, algorithm, architecture, &mut provided)?;
                }
            }
        }
        for header in &cbom.facades {
            let refs = provided.remove(&header.facade.name).unwrap_or_default();
            self.library(header, library_ref, &refs)?;
        }
        let aggregate = if binary.dependencies_complete {
            "complete"
        } else {
            "incomplete"
        };
        self.compositions
            .entry(binary.bom_ref.to_owned())
            .or_insert(aggregate);
        Ok(out)
    }

    /// The `alg:<id>` assets of the algorithms a protocol's suites and
    /// groups name.
    fn protocol_algorithms(
        &mut self,
        header: &FacadeHeader,
        algorithm: &AlgorithmRecord,
        architecture: Architecture,
        provided: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<(), MappingError> {
        let Some(protocol) = &algorithm.protocol else {
            return Ok(());
        };
        let ids: BTreeSet<&String> = protocol
            .suites
            .iter()
            .flat_map(|s| s.algorithms.iter())
            .chain(protocol.groups.iter())
            .collect();
        for id in ids {
            let Some(named) = header.algorithm(id) else {
                continue;
            };
            let reference = format!("alg:{id}");
            let mut extra = BTreeSet::new();
            property(&mut extra, "seaworthy:facade", facade_label(header));
            let of = Described {
                reference: &reference,
                algorithm: named,
                header,
                operation: None,
                architecture,
            };
            let component = asset(&of, None, extra, Value::Null);
            self.insert(&reference, component)?;
            provided
                .entry(header.facade.name.clone())
                .or_default()
                .push(reference);
        }
        Ok(())
    }

    /// Adds a declared third-party implementation the binary `binary_ref`
    /// links (its crate's component is `crate_ref`): an asset
    /// `declared:<id>` by `manifest-analysis` at confidence 0.6, which the
    /// crate `provides`; the binary's composition becomes `incomplete`.
    ///
    /// # Errors
    /// [`MappingError::Conflict`] when the entry is already in the
    /// collection with other contents.
    pub fn add_declaration(
        &mut self,
        binary_ref: &str,
        declaration: &Declaration,
        crate_ref: &str,
        architecture: Architecture,
    ) -> Result<(), MappingError> {
        let reference = format!("declared:{}", declaration.id);
        let mut algorithm = Map::new();
        if let Some(primitive) = declaration.primitive {
            algorithm.insert("primitive".into(), json!(primitive.name()));
        }
        algorithm.insert("executionEnvironment".into(), json!("software-plain-ram"));
        algorithm.insert(
            "implementationPlatform".into(),
            json!(implementation_platform(architecture)),
        );
        let mut extra = BTreeSet::new();
        property(
            &mut extra,
            "seaworthy:crate",
            declaration.crate_name.clone(),
        );
        property(&mut extra, "seaworthy:purpose", declaration.purpose.name());
        property(
            &mut extra,
            "seaworthy:reached",
            declaration.reached.to_string(),
        );
        if !declaration.parents.is_empty() {
            let mut parents = declaration.parents.clone();
            parents.sort();
            property(&mut extra, "seaworthy:parents", parents.join(", "));
        }
        if let Some(fixed_by) = &declaration.fixed_by {
            property(&mut extra, "seaworthy:fixed-by", fixed_by.clone());
        }
        let component = json!({
            "type": "cryptographic-asset",
            "bom-ref": reference,
            "name": declaration.algorithm,
            "description": declaration.reason,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": Value::Object(algorithm),
            },
            "properties": properties(&extra),
            "evidence": {
                "identity": [{
                    "field": "name",
                    "confidence": 0.6,
                    "methods": [{
                        "technique": "manifest-analysis",
                        "confidence": 0.6,
                        "value": "declared beside the dependency policy; the crate is in the binary's cargo auditable data",
                    }],
                }],
            },
        });
        self.insert(&reference, component)?;
        self.depends(binary_ref, &reference);
        self.dependencies
            .entry(crate_ref.to_owned())
            .or_default()
            .provides
            .insert(reference);
        self.compositions
            .insert(binary_ref.to_owned(), "incomplete");
        Ok(())
    }

    /// Whether nothing was added but binaries without records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.components.is_empty() && self.keys.is_empty() && self.libraries.is_empty()
    }

    /// Adds the collection to a document's `components` (by bom-ref) and
    /// `dependencies` (by ref): a backend crate the document already lists
    /// gains the module's properties; returns the `compositions` entries,
    /// sorted.
    ///
    /// # Errors
    /// [`MappingError::Conflict`] when the document already holds one of
    /// the assets' bom-refs with other contents.
    pub fn merge_into(
        self,
        components: &mut BTreeMap<String, Value>,
        dependencies: &mut BTreeMap<String, Dependency>,
    ) -> Result<Vec<Value>, MappingError> {
        for (reference, component) in self.components {
            match components.get(&reference) {
                Some(existing) if *existing != component => {
                    return Err(MappingError::Conflict(reference));
                }
                _ => {
                    components.insert(reference, component);
                }
            }
        }
        for (reference, facts) in self.keys {
            let mut material = Map::new();
            if let [kind] = facts.types.iter().collect::<Vec<_>>().as_slice() {
                material.insert("type".into(), json!(kind));
            }
            if let Some(id) = &facts.id {
                material.insert("id".into(), json!(id));
            }
            if let [size] = facts.sizes.iter().collect::<Vec<_>>().as_slice() {
                material.insert("size".into(), json!(size));
            }
            if let Some(sealing) = facts.sealed_by.first() {
                material.insert(
                    "securedBy".into(),
                    json!({"mechanism": "Software", "algorithmRef": sealing}),
                );
            }
            let mut extra = BTreeSet::new();
            for source in &facts.sources {
                property(&mut extra, "seaworthy:key-source", *source);
            }
            for slot in &facts.slots {
                property(&mut extra, "seaworthy:key-slot", slot.clone());
            }
            let component = json!({
                "type": "cryptographic-asset",
                "bom-ref": reference,
                "name": facts.name,
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": Value::Object(material),
                },
                "properties": properties(&extra),
            });
            if components.get(&reference).is_some_and(|c| *c != component) {
                return Err(MappingError::Conflict(reference));
            }
            components.insert(reference, component);
        }
        for (reference, facts) in self.libraries {
            let entry = components.entry(reference.clone()).or_insert_with(|| {
                json!({
                    "type": "library",
                    "bom-ref": reference,
                    "name": facts.name,
                    "version": facts.version,
                    "purl": reference,
                })
            });
            let Some(object) = entry.as_object_mut() else {
                return Err(MappingError::Conflict(reference));
            };
            let mut pairs: BTreeSet<(String, String)> = object
                .get("properties")
                .and_then(Value::as_array)
                .map(|existing| {
                    existing
                        .iter()
                        .filter_map(|p| {
                            Some((
                                p.get("name")?.as_str()?.to_owned(),
                                p.get("value")?.as_str()?.to_owned(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            pairs.extend(facts.properties);
            if !pairs.is_empty() {
                object.insert("properties".into(), properties(&pairs));
            }
            if !facts.references.is_empty() {
                let mut references: Vec<Value> = object
                    .get("externalReferences")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for (url, comment) in &facts.references {
                    let reference =
                        json!({"type": "certification-report", "url": url, "comment": comment});
                    if !references.contains(&reference) {
                        references.push(reference);
                    }
                }
                object.insert("externalReferences".into(), Value::Array(references));
            }
        }
        for (reference, dependency) in self.dependencies {
            let entry = dependencies.entry(reference).or_default();
            entry.depends_on.extend(dependency.depends_on);
            entry.provides.extend(dependency.provides);
        }
        Ok(self
            .compositions
            .into_iter()
            .map(|(binary, aggregate)| json!({"aggregate": aggregate, "dependencies": [binary]}))
            .collect())
    }
}
