//! A workspace's declarations of cryptography its binaries' dependencies
//! do outside the cryptography facade (`[defaults] crypto-declarations`),
//! which `package` writes into each SBOM whose binaries link the crate.
//!
//! The file is reviewed beside the workspace's dependency policy, which
//! fails on an implementation crate without an entry; seaworthy reads it,
//! it does not enforce it:
//!
//! ```toml
//! format = "seaworthy-crypto-declarations:1"
//!
//! [[declaration]]
//! id = "websocket-accept"            # unique; the asset is declared:<id>
//! crate = "sha1"                     # the crate that does the cryptography
//! parents = ["tungstenite"]          # the crates allowed to bring it in
//! algorithm = "SHA-1"
//! primitive = "hash"                 # CycloneDX's primitive (optional)
//! purpose = "interoperability"       # one of the use purposes
//! fixed-by = "RFC 6455"              # optional
//! reached = true                     # whether the binary reaches it
//! reason = "the WebSocket handshake's accept key"
//! ```
//!
//! Each entry whose crate a binary's `cargo auditable` data lists becomes
//! a `cryptographic-asset` by `manifest-analysis` at confidence 0.6: the
//! crate is linked, but nothing proves which of its functions are.

use std::path::Path;

use serde::Deserialize;

use seaworthy_cbom::cyclonedx::Declaration;
use seaworthy_cbom::{Primitive, Purpose};

use crate::DistError;
use crate::config::Config;

/// The file's format tag.
pub const FORMAT: &str = "seaworthy-crypto-declarations:1";

/// The largest declarations file read.
const MAX_FILE: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    #[serde(default)]
    declaration: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Entry {
    id: String,
    #[serde(rename = "crate")]
    crate_name: String,
    #[serde(default)]
    parents: Vec<String>,
    algorithm: String,
    #[serde(default)]
    primitive: Option<String>,
    purpose: String,
    #[serde(default)]
    fixed_by: Option<String>,
    reached: bool,
    reason: String,
}

/// One line of 1 to `max` bytes, without control characters.
fn line(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && !text.chars().any(char::is_control)
}

/// Parses a declarations file's text.
///
/// # Errors
/// [`DistError::Config`] naming the entry and the rule it breaks.
pub fn parse(text: &str) -> Result<Vec<Declaration>, DistError> {
    let bad = |why: String| DistError::Config(format!("defaults.crypto-declarations: {why}"));
    let file: File = toml::from_str(text).map_err(|e| bad(e.to_string()))?;
    if file.format != FORMAT {
        return Err(bad(format!(
            "format is {:?}; this seaworthy reads {FORMAT:?}",
            file.format
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(file.declaration.len());
    for entry in file.declaration {
        let id_ok = (1..=64).contains(&entry.id.len())
            && entry
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !id_ok {
            return Err(bad(format!(
                "id {:?}: 1 to 64 of a-z, 0-9, '-' and '.'",
                entry.id
            )));
        }
        let at = |what: &str| bad(format!("{}: {what}", entry.id));
        if !ids.insert(entry.id.clone()) {
            return Err(at("the id appears twice"));
        }
        for (field, value, max) in [
            ("crate", &entry.crate_name, 64),
            ("algorithm", &entry.algorithm, 120),
            ("reason", &entry.reason, seaworthy_cbom::MAX_REASON),
        ] {
            if !line(value, max) {
                return Err(at(&format!("{field}: one line of 1 to {max} bytes")));
            }
        }
        if entry.parents.iter().any(|p| !line(p, 64)) {
            return Err(at("parents: crate names"));
        }
        let purpose = Purpose::from_name(&entry.purpose)
            .filter(|p| *p != Purpose::Test)
            .ok_or_else(|| {
                at("purpose: one of the use purposes (confidentiality … interoperability)")
            })?;
        let mut declaration = Declaration::new(
            &entry.id,
            &entry.crate_name,
            &entry.algorithm,
            purpose,
            &entry.reason,
        )
        .with_parents(entry.parents)
        .with_reached(entry.reached);
        if let Some(primitive) = &entry.primitive {
            let primitive = Primitive::from_name(primitive)
                .ok_or_else(|| at("primitive: a CycloneDX primitive (hash, mac, ae, …)"))?;
            declaration = declaration.with_primitive(primitive);
        }
        if let Some(fixed_by) = &entry.fixed_by {
            if !line(fixed_by, 120) {
                return Err(at("fixed-by: one line of 1 to 120 bytes"));
            }
            declaration = declaration.with_fixed_by(fixed_by);
        }
        out.push(declaration);
    }
    Ok(out)
}

/// The declarations `[defaults] crypto-declarations` names (relative to
/// `seaworthy.toml`); none without the key.
///
/// # Errors
/// [`DistError::Io`] reading the file; [`DistError::Config`] for its
/// contents.
pub fn load(config: &Config) -> Result<Vec<Declaration>, DistError> {
    let Some(relative) = &config.defaults.crypto_declarations else {
        return Ok(Vec::new());
    };
    read(&config.dir.join(relative))
}

fn read(path: &Path) -> Result<Vec<Declaration>, DistError> {
    let size = std::fs::metadata(path)
        .map_err(|e| DistError::io(path, e))?
        .len();
    if size > MAX_FILE {
        return Err(DistError::Config(format!(
            "defaults.crypto-declarations: {} is larger than {MAX_FILE} bytes",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path).map_err(|e| DistError::io(path, e))?;
    parse(&text)
}
