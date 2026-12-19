//! The decoder: a section's bytes to records, failing closed, and a
//! binary's records checked against each other ([`Cbom`]).
//!
//! [`decode_section`] accepts exactly what the encoder can write, plus
//! tags it does not know (skipped, as the format says) and zero padding
//! between records. Everything else is an error naming the offset: another
//! magic or format major, an unknown kind, a frame or field that overruns,
//! a repeated field that is not a list, a missing required field, a value
//! of the wrong size, text that is not UTF-8 or holds a control character,
//! a code this reader does not know, and the length rules of `protects` and
//! `reason`. A reader that refused nothing it did not understand could
//! write a document that leaves records out; this one cannot.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use alloc::vec::Vec;

use crate::model::{
    CertificateStatus, CertificationLevel, CryptoFunctions, FipsFlags, KeyForm, Kind, MAX_PROTECTS,
    MAX_REASON, Mode, Padding, Primitive, ProtocolType, Purpose, tag,
};
use crate::{FORMAT_MAJOR, MAGIC, MAX_RECORDS_BYTES};

/// What is wrong with a section's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// More than [`MAX_RECORDS_BYTES`] bytes.
    TooLarge,
    /// Bytes that are neither padding nor a record's magic.
    NoMagic,
    /// A format major this reader does not know.
    UnknownMajor(u8),
    /// A kind this reader does not know.
    UnknownKind(u8),
    /// A frame shorter than 8 bytes, or longer than what follows.
    BadLength,
    /// A field that runs past its record.
    FieldOverrun,
    /// A required field is missing (its tag).
    Missing(u8),
    /// A field that is not a list appears twice (its tag).
    Repeated(u8),
    /// A field's value has the wrong size, or a bad value (its tag).
    BadValue(u8),
    /// A text field is empty, not UTF-8, or holds a control character
    /// (its tag).
    BadText(u8),
    /// A field this record's other fields rule out (its tag).
    Unexpected(u8),
}

/// What is wrong with a section's bytes, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError {
    /// The offset in the section of the record (or the bytes) at fault.
    pub offset: usize,
    /// What is wrong.
    pub kind: DecodeErrorKind,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let at = self.offset;
        match &self.kind {
            DecodeErrorKind::TooLarge => {
                write!(f, "more than {MAX_RECORDS_BYTES} bytes of records")
            }
            DecodeErrorKind::NoMagic => write!(f, "no record magic at offset {at}"),
            DecodeErrorKind::UnknownMajor(major) => write!(
                f,
                "a record of format {major} at offset {at}: this reader knows format {FORMAT_MAJOR}"
            ),
            DecodeErrorKind::UnknownKind(kind) => {
                write!(f, "a record of unknown kind {kind} at offset {at}")
            }
            DecodeErrorKind::BadLength => write!(f, "a record's length is wrong at offset {at}"),
            DecodeErrorKind::FieldOverrun => {
                write!(f, "a field runs past its record at offset {at}")
            }
            DecodeErrorKind::Missing(t) => {
                write!(f, "the record at offset {at} lacks field {t:#04x}")
            }
            DecodeErrorKind::Repeated(t) => {
                write!(f, "the record at offset {at} repeats field {t:#04x}")
            }
            DecodeErrorKind::BadValue(t) => {
                write!(
                    f,
                    "the record at offset {at} has a bad value in field {t:#04x}"
                )
            }
            DecodeErrorKind::BadText(t) => write!(
                f,
                "the record at offset {at} has bad text in field {t:#04x} (empty, not UTF-8, or a control character)"
            ),
            DecodeErrorKind::Unexpected(t) => write!(
                f,
                "the record at offset {at} has field {t:#04x}, which its other fields rule out"
            ),
        }
    }
}

impl core::error::Error for DecodeError {}

/// A facade record: what the facade links.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct FacadeRecord {
    /// The facade's name (its crate).
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its enabled cargo features.
    pub features: Vec<String>,
    /// Its backend, when it states one.
    pub backend: Option<BackendRecord>,
    /// The module its backend links, when it states one.
    pub module: Option<ModuleRecord>,
    /// Whether every cryptographic entry point takes a use. When not, the
    /// binary's scope is `declared`.
    pub uses_on_every_entry_point: bool,
}

/// A facade's backend.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct BackendRecord {
    /// The backend crate's name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The library it builds on.
    pub library: Option<String>,
}

/// The cryptographic module a facade's backend links.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct ModuleRecord {
    /// The module's name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Whether this build is its FIPS build.
    pub fips_build: bool,
    /// Its certificate status (`Unknown` when the facade states none).
    pub certificate: CertificateStatus,
    /// The certificate's number.
    pub certificate_number: Option<String>,
    /// The date of the status statement, `YYYY-MM-DD`.
    pub certificate_date: Option<String>,
    /// Where the status is published.
    pub certificate_url: Option<String>,
    /// The module's symbol prefix.
    pub symbol_prefix: Option<String>,
    /// The levels its validated certificate states.
    pub certification_levels: Vec<CertificationLevel>,
}

/// A cipher suite of a protocol.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct CipherSuiteRecord {
    /// Its name.
    pub name: String,
    /// Its IANA identifier.
    pub identifier: String,
    /// The algorithm ids it runs.
    pub algorithms: Vec<String>,
}

/// A protocol's part of an algorithm record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct ProtocolRecord {
    /// Its type.
    pub kind: ProtocolType,
    /// Its versions.
    pub versions: Vec<String>,
    /// Its cipher suites.
    pub suites: Vec<CipherSuiteRecord>,
    /// Its key-exchange groups' algorithm ids, in preference order.
    pub groups: Vec<String>,
    /// Its certificate signature algorithms.
    pub signature_algorithms: Vec<String>,
}

/// An algorithm (or protocol) record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct AlgorithmRecord {
    /// The facade that states it.
    pub facade: String,
    /// Its id, unique within the facade.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its primitive (an algorithm's; a protocol has none).
    pub primitive: Option<Primitive>,
    /// Its parameter set.
    pub parameter_set: Option<String>,
    /// Its mode.
    pub mode: Option<Mode>,
    /// Its padding.
    pub padding: Option<Padding>,
    /// Its elliptic curve.
    pub curve: Option<String>,
    /// Its OID.
    pub oid: Option<String>,
    /// Its classical security level in bits.
    pub classical_bits: Option<u16>,
    /// Its NIST quantum security level.
    pub quantum_level: Option<u8>,
    /// The protocol's part, for a protocol.
    pub protocol: Option<ProtocolRecord>,
}

/// An operation record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct OperationRecord {
    /// The facade that states it.
    pub facade: String,
    /// Its id, unique within the facade.
    pub id: String,
    /// The algorithm ids it may run.
    pub runs: Vec<String>,
    /// Its crypto functions.
    pub functions: CryptoFunctions,
    /// Its FIPS flags in this build.
    pub fips: FipsFlags,
    /// A condition of the approval.
    pub condition: Option<String>,
    /// The key-use policy it applies.
    pub key_use_policy: Option<String>,
}

/// A use's purpose as its record states it: the code, and the name a
/// reader that does not know the code still shows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PurposeCode {
    /// The code.
    pub code: u8,
    /// The name.
    pub name: String,
}

impl PurposeCode {
    /// The purpose, if this reader knows its code.
    #[must_use]
    pub fn purpose(&self) -> Option<Purpose> {
        Purpose::from_code(self.code)
    }
}

/// A use's key reference.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KeyRecord {
    /// Keyless.
    None,
    /// Made for one operation or session, never stored.
    Ephemeral,
    /// A key of the inventory, by id.
    Inventory(String),
    /// A key slot, by path.
    Slot(String),
    /// Keys kept as data: their class, and the path of the use that seals
    /// them.
    Data {
        /// The class.
        class: String,
        /// The sealing use's path.
        sealed_by: String,
    },
    /// The output of another use, by path.
    Derived(String),
}

impl KeyRecord {
    /// The reference's form.
    #[must_use]
    pub fn form(&self) -> KeyForm {
        match self {
            Self::None => KeyForm::None,
            Self::Ephemeral => KeyForm::Ephemeral,
            Self::Inventory(_) => KeyForm::Inventory,
            Self::Slot(_) => KeyForm::Slot,
            Self::Data { .. } => KeyForm::Data,
            Self::Derived(_) => KeyForm::Derived,
        }
    }
}

/// A use record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct UseRecord {
    /// The use's path: its id.
    pub path: String,
    /// The crate (package) that defines it.
    pub crate_name: String,
    /// That crate's version.
    pub crate_version: String,
    /// The facade whose operation it uses.
    pub facade: String,
    /// The operation's id in that facade's header.
    pub operation: String,
    /// What it is for.
    pub purpose: PurposeCode,
    /// What an attacker gets if it fails.
    pub protects: String,
    /// The key it runs under.
    pub key: KeyRecord,
    /// Why it must exist.
    pub reason: String,
    /// The external specification that fixes its algorithm.
    pub fixed_by: Option<String>,
    /// Its definition's file.
    pub file: String,
    /// Its definition's line.
    pub line: u32,
    /// Its definition's column.
    pub column: u32,
}

/// A binding record: a key slot bound to a key id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct BindingRecord {
    /// The slot's path.
    pub slot: String,
    /// The key id.
    pub key_id: String,
    /// The crate that binds it.
    pub binding_crate: String,
    /// The binding's file.
    pub file: String,
    /// The binding's line.
    pub line: u32,
}

/// One decoded record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Record {
    /// A facade record.
    Facade(FacadeRecord),
    /// An algorithm record.
    Algorithm(AlgorithmRecord),
    /// An operation record.
    Operation(OperationRecord),
    /// A use record.
    Use(UseRecord),
    /// A binding record.
    Binding(BindingRecord),
}

impl Record {
    /// The record's kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Facade(_) => Kind::Facade,
            Self::Algorithm(_) => Kind::Algorithm,
            Self::Operation(_) => Kind::Operation,
            Self::Use(_) => Kind::Use,
            Self::Binding(_) => Kind::Binding,
        }
    }
}

/// The highest tag any kind defines, plus one: the size of the field table.
const TAGS: usize = 0x51;

/// A record's fields, by tag. A tag past [`TAGS`] is unknown and skipped.
struct Fields<'a> {
    by_tag: [Vec<&'a [u8]>; TAGS],
    offset: usize,
}

impl<'a> Fields<'a> {
    fn parse(body: &'a [u8], offset: usize) -> Result<Self, DecodeError> {
        let mut by_tag: [Vec<&'a [u8]>; TAGS] = core::array::from_fn(|_| Vec::new());
        let mut rest = body;
        while !rest.is_empty() {
            let overrun = DecodeError {
                offset,
                kind: DecodeErrorKind::FieldOverrun,
            };
            let [field_tag, lo, hi, tail @ ..] = rest else {
                return Err(overrun);
            };
            let len = usize::from(u16::from_le_bytes([*lo, *hi]));
            let (value, after) = tail.split_at_checked(len).ok_or(overrun)?;
            if let Some(slot) = by_tag.get_mut(usize::from(*field_tag)) {
                slot.push(value);
            }
            rest = after;
        }
        Ok(Self { by_tag, offset })
    }

    fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        DecodeError {
            offset: self.offset,
            kind,
        }
    }

    fn all(&self, field_tag: u8) -> &[&'a [u8]] {
        self.by_tag
            .get(usize::from(field_tag))
            .map_or(&[], Vec::as_slice)
    }

    /// The field, if present; an error if it is repeated.
    fn one(&self, field_tag: u8) -> Result<Option<&'a [u8]>, DecodeError> {
        match self.all(field_tag) {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(self.error(DecodeErrorKind::Repeated(field_tag))),
        }
    }

    fn required(&self, field_tag: u8) -> Result<&'a [u8], DecodeError> {
        self.one(field_tag)?
            .ok_or_else(|| self.error(DecodeErrorKind::Missing(field_tag)))
    }

    fn text_of(&self, field_tag: u8, value: &[u8]) -> Result<String, DecodeError> {
        text(value)
            .map(str::to_owned)
            .ok_or_else(|| self.error(DecodeErrorKind::BadText(field_tag)))
    }

    fn text(&self, field_tag: u8) -> Result<String, DecodeError> {
        self.text_of(field_tag, self.required(field_tag)?)
    }

    fn optional_text(&self, field_tag: u8) -> Result<Option<String>, DecodeError> {
        self.one(field_tag)?
            .map(|value| self.text_of(field_tag, value))
            .transpose()
    }

    fn texts(&self, field_tag: u8) -> Result<Vec<String>, DecodeError> {
        self.all(field_tag)
            .iter()
            .map(|value| self.text_of(field_tag, value))
            .collect()
    }

    fn byte_of(&self, field_tag: u8, value: &[u8]) -> Result<u8, DecodeError> {
        match value {
            [byte] => Ok(*byte),
            _ => Err(self.error(DecodeErrorKind::BadValue(field_tag))),
        }
    }

    fn byte(&self, field_tag: u8) -> Result<u8, DecodeError> {
        self.byte_of(field_tag, self.required(field_tag)?)
    }

    fn optional_byte(&self, field_tag: u8) -> Result<Option<u8>, DecodeError> {
        self.one(field_tag)?
            .map(|value| self.byte_of(field_tag, value))
            .transpose()
    }

    fn flag(&self, field_tag: u8) -> Result<bool, DecodeError> {
        match self.byte(field_tag)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.error(DecodeErrorKind::BadValue(field_tag))),
        }
    }

    fn u16_of(&self, field_tag: u8, value: &[u8]) -> Result<u16, DecodeError> {
        match value {
            [lo, hi] => Ok(u16::from_le_bytes([*lo, *hi])),
            _ => Err(self.error(DecodeErrorKind::BadValue(field_tag))),
        }
    }

    fn u32(&self, field_tag: u8) -> Result<u32, DecodeError> {
        match self.required(field_tag)? {
            [a, b, c, d] => Ok(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => Err(self.error(DecodeErrorKind::BadValue(field_tag))),
        }
    }

    /// A field whose value is CycloneDX's spelling of one of its enums.
    fn named<T>(
        &self,
        field_tag: u8,
        from_name: fn(&str) -> Option<T>,
    ) -> Result<Option<T>, DecodeError> {
        self.optional_text(field_tag)?
            .map(|name| {
                from_name(&name).ok_or_else(|| self.error(DecodeErrorKind::BadValue(field_tag)))
            })
            .transpose()
    }

    fn absent(&self, field_tag: u8) -> Result<(), DecodeError> {
        if self.all(field_tag).is_empty() {
            Ok(())
        } else {
            Err(self.error(DecodeErrorKind::Unexpected(field_tag)))
        }
    }
}

/// `value` as text: UTF-8, not empty, no control character.
fn text(value: &[u8]) -> Option<&str> {
    let text = core::str::from_utf8(value).ok()?;
    let clean = !text.is_empty() && !text.bytes().any(|b| b < 0x20 || b == 0x7f);
    clean.then_some(text)
}

fn facade(f: &Fields<'_>) -> Result<FacadeRecord, DecodeError> {
    let backend = match f.optional_text(tag::BACKEND)? {
        Some(name) => Some(BackendRecord {
            name,
            version: f.text(tag::BACKEND_VERSION)?,
            library: f.optional_text(tag::BACKEND_LIBRARY)?,
        }),
        None => {
            f.absent(tag::BACKEND_VERSION)?;
            f.absent(tag::BACKEND_LIBRARY)?;
            None
        }
    };
    let module = match f.optional_text(tag::MODULE)? {
        Some(name) => {
            let fips_build = match f.optional_byte(tag::FIPS_BUILD)? {
                None | Some(0) => false,
                Some(1) => true,
                Some(_) => return Err(f.error(DecodeErrorKind::BadValue(tag::FIPS_BUILD))),
            };
            let certificate = match f.optional_byte(tag::CERTIFICATE_STATUS)? {
                None => CertificateStatus::Unknown,
                Some(code) => CertificateStatus::from_code(code)
                    .ok_or_else(|| f.error(DecodeErrorKind::BadValue(tag::CERTIFICATE_STATUS)))?,
            };
            let certificate_date = f.optional_text(tag::CERTIFICATE_DATE)?;
            if let Some(date) = &certificate_date
                && !crate::encode::is_date(date.as_bytes())
            {
                return Err(f.error(DecodeErrorKind::BadValue(tag::CERTIFICATE_DATE)));
            }
            let certification_levels = f
                .texts(tag::CERTIFICATION_LEVEL)?
                .iter()
                .map(|name| {
                    CertificationLevel::from_name(name)
                        .ok_or_else(|| f.error(DecodeErrorKind::BadValue(tag::CERTIFICATION_LEVEL)))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if !certification_levels.is_empty() && certificate != CertificateStatus::Validated {
                return Err(f.error(DecodeErrorKind::Unexpected(tag::CERTIFICATION_LEVEL)));
            }
            Some(ModuleRecord {
                name,
                version: f.text(tag::MODULE_VERSION)?,
                fips_build,
                certificate,
                certificate_number: f.optional_text(tag::CERTIFICATE_NUMBER)?,
                certificate_date,
                certificate_url: f.optional_text(tag::CERTIFICATE_URL)?,
                symbol_prefix: f.optional_text(tag::SYMBOL_PREFIX)?,
                certification_levels,
            })
        }
        None => {
            for module_tag in [
                tag::MODULE_VERSION,
                tag::FIPS_BUILD,
                tag::CERTIFICATE_STATUS,
                tag::CERTIFICATE_NUMBER,
                tag::CERTIFICATE_DATE,
                tag::CERTIFICATE_URL,
                tag::SYMBOL_PREFIX,
                tag::CERTIFICATION_LEVEL,
            ] {
                f.absent(module_tag)?;
            }
            None
        }
    };
    Ok(FacadeRecord {
        name: f.text(tag::FACADE)?,
        version: f.text(tag::FACADE_VERSION)?,
        features: f.texts(tag::FEATURE)?,
        backend,
        module,
        uses_on_every_entry_point: f.flag(tag::USES_ON_EVERY_ENTRY_POINT)?,
    })
}

/// A cipher suite's value: texts, each a u16 length and its bytes.
fn suite(f: &Fields<'_>, value: &[u8]) -> Result<CipherSuiteRecord, DecodeError> {
    let bad = || f.error(DecodeErrorKind::BadValue(tag::CIPHER_SUITE));
    let mut parts = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let [lo, hi, tail @ ..] = rest else {
            return Err(bad());
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi]));
        let (part, after) = tail.split_at_checked(len).ok_or_else(bad)?;
        parts.push(f.text_of(tag::CIPHER_SUITE, part)?);
        rest = after;
    }
    let mut parts = parts.into_iter();
    let (Some(name), Some(identifier)) = (parts.next(), parts.next()) else {
        return Err(bad());
    };
    let algorithms: Vec<String> = parts.collect();
    if algorithms.is_empty() {
        return Err(bad());
    }
    Ok(CipherSuiteRecord {
        name,
        identifier,
        algorithms,
    })
}

fn algorithm(f: &Fields<'_>) -> Result<AlgorithmRecord, DecodeError> {
    let primitive = f.named(tag::PRIMITIVE, Primitive::from_name)?;
    let protocol = match f.named(tag::PROTOCOL, ProtocolType::from_name)? {
        Some(kind) => {
            if primitive.is_some() {
                return Err(f.error(DecodeErrorKind::Unexpected(tag::PRIMITIVE)));
            }
            Some(ProtocolRecord {
                kind,
                versions: f.texts(tag::PROTOCOL_VERSION)?,
                suites: f
                    .all(tag::CIPHER_SUITE)
                    .iter()
                    .map(|value| suite(f, value))
                    .collect::<Result<_, _>>()?,
                groups: f.texts(tag::GROUP)?,
                signature_algorithms: f.texts(tag::SIGNATURE_ALGORITHM)?,
            })
        }
        None => {
            if primitive.is_none() {
                return Err(f.error(DecodeErrorKind::Missing(tag::PRIMITIVE)));
            }
            for protocol_tag in [
                tag::PROTOCOL_VERSION,
                tag::CIPHER_SUITE,
                tag::GROUP,
                tag::SIGNATURE_ALGORITHM,
            ] {
                f.absent(protocol_tag)?;
            }
            None
        }
    };
    let quantum_level = f.optional_byte(tag::QUANTUM_LEVEL)?;
    if quantum_level.is_some_and(|level| level > 6) {
        return Err(f.error(DecodeErrorKind::BadValue(tag::QUANTUM_LEVEL)));
    }
    Ok(AlgorithmRecord {
        facade: f.text(tag::FACADE)?,
        id: f.text(tag::ALGORITHM)?,
        name: f.text(tag::NAME)?,
        primitive,
        parameter_set: f.optional_text(tag::PARAMETER_SET)?,
        mode: f.named(tag::MODE, Mode::from_name)?,
        padding: f.named(tag::PADDING, Padding::from_name)?,
        curve: f.optional_text(tag::CURVE)?,
        oid: f.optional_text(tag::OID)?,
        classical_bits: f
            .one(tag::CLASSICAL_BITS)?
            .map(|value| f.u16_of(tag::CLASSICAL_BITS, value))
            .transpose()?,
        quantum_level,
        protocol,
    })
}

fn operation(f: &Fields<'_>) -> Result<OperationRecord, DecodeError> {
    let runs = f.texts(tag::RUNS)?;
    if runs.is_empty() {
        return Err(f.error(DecodeErrorKind::Missing(tag::RUNS)));
    }
    let functions = f.u16_of(tag::FUNCTIONS, f.required(tag::FUNCTIONS)?)?;
    let fips = f.byte(tag::FIPS)?;
    Ok(OperationRecord {
        facade: f.text(tag::FACADE)?,
        id: f.text(tag::OPERATION)?,
        runs,
        functions: CryptoFunctions::from_bits(functions)
            .ok_or_else(|| f.error(DecodeErrorKind::BadValue(tag::FUNCTIONS)))?,
        fips: FipsFlags::from_bits(fips)
            .ok_or_else(|| f.error(DecodeErrorKind::BadValue(tag::FIPS)))?,
        condition: f.optional_text(tag::CONDITION)?,
        key_use_policy: f.optional_text(tag::KEY_USE_POLICY)?,
    })
}

fn key(f: &Fields<'_>) -> Result<KeyRecord, DecodeError> {
    let form = KeyForm::from_code(f.byte(tag::KEY_FORM)?)
        .ok_or_else(|| f.error(DecodeErrorKind::BadValue(tag::KEY_FORM)))?;
    if form != KeyForm::Data {
        f.absent(tag::SEALED_BY)?;
    }
    Ok(match form {
        KeyForm::None | KeyForm::Ephemeral => {
            f.absent(tag::KEY)?;
            if form == KeyForm::None {
                KeyRecord::None
            } else {
                KeyRecord::Ephemeral
            }
        }
        KeyForm::Inventory => KeyRecord::Inventory(f.text(tag::KEY)?),
        KeyForm::Slot => KeyRecord::Slot(f.text(tag::KEY)?),
        KeyForm::Derived => KeyRecord::Derived(f.text(tag::KEY)?),
        KeyForm::Data => KeyRecord::Data {
            class: f.text(tag::KEY)?,
            sealed_by: f.text(tag::SEALED_BY)?,
        },
    })
}

fn use_record(f: &Fields<'_>) -> Result<UseRecord, DecodeError> {
    let code = f.byte(tag::PURPOSE)?;
    let name = f.text(tag::PURPOSE_NAME)?;
    // A known code must carry its own name; an unknown one any name.
    if let Some(known) = Purpose::from_code(code)
        && known.name() != name
    {
        return Err(f.error(DecodeErrorKind::BadValue(tag::PURPOSE_NAME)));
    }
    let protects = f.text(tag::PROTECTS)?;
    if protects.len() > MAX_PROTECTS {
        return Err(f.error(DecodeErrorKind::BadValue(tag::PROTECTS)));
    }
    let reason = f.text(tag::REASON)?;
    if reason.len() > MAX_REASON {
        return Err(f.error(DecodeErrorKind::BadValue(tag::REASON)));
    }
    Ok(UseRecord {
        path: f.text(tag::PATH)?,
        crate_name: f.text(tag::CRATE)?,
        crate_version: f.text(tag::CRATE_VERSION)?,
        facade: f.text(tag::FACADE)?,
        operation: f.text(tag::OPERATION)?,
        purpose: PurposeCode { code, name },
        protects,
        key: key(f)?,
        reason,
        fixed_by: f.optional_text(tag::FIXED_BY)?,
        file: f.text(tag::FILE)?,
        line: f.u32(tag::LINE)?,
        column: f.u32(tag::COLUMN)?,
    })
}

fn binding(f: &Fields<'_>) -> Result<BindingRecord, DecodeError> {
    Ok(BindingRecord {
        slot: f.text(tag::SLOT)?,
        key_id: f.text(tag::KEY_ID)?,
        binding_crate: f.text(tag::BINDING_CRATE)?,
        file: f.text(tag::FILE)?,
        line: f.u32(tag::LINE)?,
    })
}

/// Decodes the record at the start of `bytes` (at `offset` in its
/// section): the record and its length.
///
/// # Errors
/// [`DecodeError`] for anything but a well-formed record of this format.
pub fn decode_record(bytes: &[u8], offset: usize) -> Result<(Record, usize), DecodeError> {
    let error = |kind| DecodeError { offset, kind };
    let [m0, m1, m2, m3, major, kind, lo, hi, ..] = bytes else {
        return Err(error(
            if bytes.starts_with(&MAGIC) || MAGIC.starts_with(bytes) {
                DecodeErrorKind::BadLength
            } else {
                DecodeErrorKind::NoMagic
            },
        ));
    };
    if [*m0, *m1, *m2, *m3] != MAGIC {
        return Err(error(DecodeErrorKind::NoMagic));
    }
    if *major != FORMAT_MAJOR {
        return Err(error(DecodeErrorKind::UnknownMajor(*major)));
    }
    let kind = Kind::from_code(*kind).ok_or(error(DecodeErrorKind::UnknownKind(*kind)))?;
    let len = usize::from(u16::from_le_bytes([*lo, *hi]));
    if len < 8 {
        return Err(error(DecodeErrorKind::BadLength));
    }
    let record = bytes.get(..len).ok_or(error(DecodeErrorKind::BadLength))?;
    let body = record.get(8..).unwrap_or_default();
    let fields = Fields::parse(body, offset)?;
    let record = match kind {
        Kind::Facade => Record::Facade(facade(&fields)?),
        Kind::Algorithm => Record::Algorithm(algorithm(&fields)?),
        Kind::Operation => Record::Operation(operation(&fields)?),
        Kind::Use => Record::Use(use_record(&fields)?),
        Kind::Binding => Record::Binding(binding(&fields)?),
    };
    Ok((record, len))
}

/// Decodes every record of a section's bytes, skipping the zero padding
/// between them.
///
/// # Errors
/// [`DecodeError`] for more than [`MAX_RECORDS_BYTES`], for bytes that are
/// neither padding nor a record, and for any malformed record.
pub fn decode_section(section: &[u8]) -> Result<Vec<Record>, DecodeError> {
    if section.len() > MAX_RECORDS_BYTES {
        return Err(DecodeError {
            offset: 0,
            kind: DecodeErrorKind::TooLarge,
        });
    }
    let mut records = Vec::new();
    let mut offset = 0usize;
    let mut rest = section;
    while let Some(skip) = rest.iter().position(|byte| *byte != 0) {
        offset = offset.saturating_add(skip);
        let at = rest.get(skip..).unwrap_or_default();
        let (record, len) = decode_record(at, offset)?;
        records.push(record);
        offset = offset.saturating_add(len);
        rest = at.get(len..).unwrap_or_default();
    }
    Ok(records)
}

/// Why a binary's records do not agree with each other.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CbomError {
    /// Two different facade records for one facade name.
    DuplicateFacade(String),
    /// Two different records for one algorithm or operation id of a
    /// facade (the facade, the id).
    DuplicateId(String, String),
    /// Two different records for one use path.
    DuplicateUse(String),
    /// Two bindings of one slot to different key ids (the slot).
    ConflictingBinding(String),
    /// A record names a facade with no facade record (the record's id, the
    /// facade).
    UnknownFacade(String, String),
    /// A use names an operation its facade's header lacks (the use, the
    /// operation).
    UnknownOperation(String, String),
    /// An operation or protocol names an algorithm id its facade's header
    /// lacks (the facade, the id).
    UnknownAlgorithm(String, String),
    /// Two facades share a backend but name different modules (the
    /// backend).
    ConflictingModules(String),
}

impl core::fmt::Display for CbomError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DuplicateFacade(name) => {
                write!(f, "two different headers for the facade {name}")
            }
            Self::DuplicateId(facade, id) => {
                write!(f, "the facade {facade} states {id} twice, differently")
            }
            Self::DuplicateUse(path) => write!(f, "two different records for the use {path}"),
            Self::ConflictingBinding(slot) => {
                write!(f, "the key slot {slot} is bound to two different keys")
            }
            Self::UnknownFacade(what, facade) => {
                write!(
                    f,
                    "{what} names the facade {facade}, whose header is not in the binary"
                )
            }
            Self::UnknownOperation(path, operation) => write!(
                f,
                "the use {path} names the operation {operation}, which its facade's header lacks"
            ),
            Self::UnknownAlgorithm(facade, id) => write!(
                f,
                "the facade {facade} names the algorithm {id}, which its header lacks"
            ),
            Self::ConflictingModules(backend) => write!(
                f,
                "two facades on the backend {backend} name different modules"
            ),
        }
    }
}

impl core::error::Error for CbomError {}

/// A facade's header: its facade record, algorithms and operations.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FacadeHeader {
    /// The facade record.
    pub facade: FacadeRecord,
    /// Its algorithms, by id.
    pub algorithms: Vec<AlgorithmRecord>,
    /// Its operations, by id.
    pub operations: Vec<OperationRecord>,
}

impl FacadeHeader {
    /// The algorithm `id`.
    #[must_use]
    pub fn algorithm(&self, id: &str) -> Option<&AlgorithmRecord> {
        self.algorithms.iter().find(|a| a.id == id)
    }

    /// The operation `id`.
    #[must_use]
    pub fn operation(&self, id: &str) -> Option<&OperationRecord> {
        self.operations.iter().find(|o| o.id == id)
    }
}

/// A binary's records, checked against each other: every use names a
/// facade whose header the binary carries and an operation that header
/// states; every operation and protocol names algorithms of its facade;
/// ids are unique; a slot is bound to one key. Identical records found
/// twice count once. Everything is sorted (facades by name, algorithms and
/// operations by id, uses by path, bindings by slot), so the view does not
/// depend on the order a linker placed the records in.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Cbom {
    /// The facades' headers.
    pub facades: Vec<FacadeHeader>,
    /// The uses.
    pub uses: Vec<UseRecord>,
    /// The bindings.
    pub bindings: Vec<BindingRecord>,
}

/// `items` sorted, identical ones once; two with the same key and
/// different contents are `conflict`.
fn unique<T: Ord + Clone, K: PartialEq>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> K,
    conflict: impl Fn(&T) -> CbomError,
) -> Result<Vec<T>, CbomError> {
    items.sort();
    items.dedup();
    for pair in items.windows(2) {
        if let [a, b] = pair
            && key(a) == key(b)
        {
            return Err(conflict(a));
        }
    }
    Ok(items)
}

impl Cbom {
    /// Checks a binary's records against each other.
    ///
    /// # Errors
    /// [`CbomError`] for the first disagreement found.
    pub fn from_records(records: Vec<Record>) -> Result<Self, CbomError> {
        let mut facades = Vec::new();
        let mut algorithms = Vec::new();
        let mut operations = Vec::new();
        let mut uses = Vec::new();
        let mut bindings = Vec::new();
        for record in records {
            match record {
                Record::Facade(r) => facades.push(r),
                Record::Algorithm(r) => algorithms.push(r),
                Record::Operation(r) => operations.push(r),
                Record::Use(r) => uses.push(r),
                Record::Binding(r) => bindings.push(r),
            }
        }
        let facades = unique(
            facades,
            |f: &FacadeRecord| f.name.clone(),
            |f| CbomError::DuplicateFacade(f.name.clone()),
        )?;
        let algorithms = unique(
            algorithms,
            |a: &AlgorithmRecord| (a.facade.clone(), a.id.clone()),
            |a| CbomError::DuplicateId(a.facade.clone(), a.id.clone()),
        )?;
        let operations = unique(
            operations,
            |o: &OperationRecord| (o.facade.clone(), o.id.clone()),
            |o| CbomError::DuplicateId(o.facade.clone(), o.id.clone()),
        )?;
        let uses = unique(
            uses,
            |u: &UseRecord| u.path.clone(),
            |u| CbomError::DuplicateUse(u.path.clone()),
        )?;
        // One binding per slot; the same key bound twice (from two sites)
        // keeps the first in order (the records sort by slot first).
        bindings.sort();
        bindings.dedup();
        let mut kept: Vec<BindingRecord> = Vec::new();
        for binding in bindings {
            match kept.last() {
                Some(last) if last.slot == binding.slot => {
                    if last.key_id != binding.key_id {
                        return Err(CbomError::ConflictingBinding(binding.slot));
                    }
                }
                _ => kept.push(binding),
            }
        }

        let mut headers: Vec<FacadeHeader> = facades
            .into_iter()
            .map(|facade| FacadeHeader {
                facade,
                algorithms: Vec::new(),
                operations: Vec::new(),
            })
            .collect();
        for algorithm in algorithms {
            let header = headers
                .iter_mut()
                .find(|h| h.facade.name == algorithm.facade)
                .ok_or_else(|| {
                    CbomError::UnknownFacade(
                        alloc::format!("the algorithm {}", algorithm.id),
                        algorithm.facade.clone(),
                    )
                })?;
            header.algorithms.push(algorithm);
        }
        for operation in operations {
            let header = headers
                .iter_mut()
                .find(|h| h.facade.name == operation.facade)
                .ok_or_else(|| {
                    CbomError::UnknownFacade(
                        alloc::format!("the operation {}", operation.id),
                        operation.facade.clone(),
                    )
                })?;
            header.operations.push(operation);
        }
        for header in &headers {
            let known = |id: &String| header.algorithm(id).is_some();
            let unknown =
                |id: &String| CbomError::UnknownAlgorithm(header.facade.name.clone(), id.clone());
            for operation in &header.operations {
                if let Some(id) = operation.runs.iter().find(|id| !known(id)) {
                    return Err(unknown(id));
                }
            }
            for algorithm in &header.algorithms {
                let Some(protocol) = &algorithm.protocol else {
                    continue;
                };
                let referenced = protocol
                    .suites
                    .iter()
                    .flat_map(|s| s.algorithms.iter())
                    .chain(protocol.groups.iter());
                for id in referenced {
                    if !known(id) {
                        return Err(unknown(id));
                    }
                }
            }
        }
        for u in &uses {
            let header = headers
                .iter()
                .find(|h| h.facade.name == u.facade)
                .ok_or_else(|| {
                    CbomError::UnknownFacade(alloc::format!("the use {}", u.path), u.facade.clone())
                })?;
            if header.operation(&u.operation).is_none() {
                return Err(CbomError::UnknownOperation(
                    u.path.clone(),
                    u.operation.clone(),
                ));
            }
        }
        for (i, a) in headers.iter().enumerate() {
            let (Some(backend), Some(module)) = (&a.facade.backend, &a.facade.module) else {
                continue;
            };
            let clash = headers.iter().skip(i.saturating_add(1)).any(|b| {
                b.facade.backend.as_ref() == Some(backend)
                    && b.facade.module.as_ref().is_some_and(|m| m != module)
            });
            if clash {
                return Err(CbomError::ConflictingModules(alloc::format!(
                    "{} {}",
                    backend.name,
                    backend.version
                )));
            }
        }
        Ok(Self {
            facades: headers,
            uses,
            bindings: kept,
        })
    }

    /// The header of the facade `name`.
    #[must_use]
    pub fn facade(&self, name: &str) -> Option<&FacadeHeader> {
        self.facades.iter().find(|h| h.facade.name == name)
    }

    /// A use's facade header and operation.
    #[must_use]
    pub fn operation_of(&self, u: &UseRecord) -> Option<(&FacadeHeader, &OperationRecord)> {
        let header = self.facade(&u.facade)?;
        Some((header, header.operation(&u.operation)?))
    }

    /// The binding of the slot `path`.
    #[must_use]
    pub fn binding(&self, path: &str) -> Option<&BindingRecord> {
        self.bindings.iter().find(|b| b.slot == path)
    }

    /// The records of `section` checked against each other: a shortcut for
    /// [`decode_section`] and [`Cbom::from_records`].
    ///
    /// # Errors
    /// [`ReadRecordsError`] for either step.
    pub fn from_section(section: &[u8]) -> Result<Self, ReadRecordsError> {
        let records = decode_section(section).map_err(ReadRecordsError::Decode)?;
        Self::from_records(records).map_err(ReadRecordsError::Records)
    }
}

/// Either step of reading records: decoding them, or checking them against
/// each other.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadRecordsError {
    /// A malformed record.
    Decode(DecodeError),
    /// Records that disagree.
    Records(CbomError),
}

impl core::fmt::Display for ReadRecordsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "malformed crypto-use records: {e}"),
            Self::Records(e) => write!(f, "inconsistent crypto-use records: {e}"),
        }
    }
}

impl core::error::Error for ReadRecordsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Records(e) => Some(e),
        }
    }
}
