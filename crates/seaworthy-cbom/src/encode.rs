//! The `const fn` encoder: what a facade states, built into relocation-free
//! bytes at compile time.
//!
//! Each description type ([`Header`], [`Use`], [`Binding`]) has
//! [`encoded_len`](Use::encoded_len) and [`encode`](Use::encode), both
//! `const fn`, so a macro can size a `[u8; N]` static and fill it in a
//! `const` item:
//!
//! ```
//! use seaworthy_cbom::{Key, Purpose, Site, Use};
//!
//! const USE: Use<'static> = Use::new(
//!     Site::new("acme-server", "1.4.0", "acme_server::crypto_uses::SESSION_TOKEN_MAC",
//!               "src/crypto_uses.rs", 7, 1),
//!     "acme-crypto",
//!     "hmac.sha256",
//!     Purpose::Integrity,
//!     "session tokens",
//!     Key::Inventory("feature/acme/session-signing"),
//!     "binds a session to its user; a forged token would be a login",
//! );
//! const LEN: usize = USE.encoded_len();
//! static RECORD: [u8; LEN] = USE.encode::<LEN>();
//! assert_eq!(&RECORD[..4], b"CBOM");
//! ```
//!
//! A description that breaks a rule of the format (an empty reason, a
//! two-line text, a record over 65 535 bytes) fails the build there, with
//! the rule as the message. The same walk measures and writes, so the
//! length and the bytes cannot disagree. The `try_` forms return the
//! error instead, for use at run time.

// The writer indexes a buffer the same walk measured (and checks each
// write's end against it first); in a `const` item an out-of-range index
// would fail the build, never a program.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "bounds are checked before each write; the encoder runs in const items"
)]

use crate::model::{
    CertificateStatus, CertificationLevel, CryptoFunctions, FipsFlags, Kind, MAX_PROTECTS,
    MAX_REASON, Mode, Padding, Primitive, ProtocolType, Purpose, tag,
};
use crate::{FORMAT_MAJOR, MAGIC, MAX_RECORD_LEN};

/// Why a description cannot be encoded: the rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeError(&'static str);

impl EncodeError {
    /// The rule, in words.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.0
    }
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for EncodeError {}

const RECORD_TOO_LONG: EncodeError =
    EncodeError("seaworthy-cbom: a record is longer than 65 535 bytes");
const FIELD_TOO_LONG: EncodeError =
    EncodeError("seaworthy-cbom: a field is longer than 65 535 bytes");
const BUFFER_TOO_SMALL: EncodeError =
    EncodeError("seaworthy-cbom: the buffer is smaller than the record");
const CONTROL: EncodeError = EncodeError(
    "seaworthy-cbom: a text holds a control character or a line break (texts are one line)",
);
const LENGTH_MISMATCH: EncodeError =
    EncodeError("seaworthy-cbom: the array's length is not the record's (use encoded_len)");

/// `?` for `const fn`.
macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(value) => value,
            Err(error) => return Err(error),
        }
    };
}

/// Checks a text: present, and free of control characters.
const fn check_text(text: &str, empty: EncodeError) -> Result<(), EncodeError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(empty);
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte < 0x20 || byte == 0x7f {
            return Err(CONTROL);
        }
        i += 1;
    }
    Ok(())
}

/// The walk that measures (`write == false`, an empty buffer) or writes.
struct Writer<'b> {
    buf: &'b mut [u8],
    at: usize,
    write: bool,
}

impl<'b> Writer<'b> {
    const fn measure(buf: &'b mut [u8]) -> Self {
        Self {
            buf,
            at: 0,
            write: false,
        }
    }

    const fn writing(buf: &'b mut [u8]) -> Self {
        Self {
            buf,
            at: 0,
            write: true,
        }
    }

    const fn put(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let Some(end) = self.at.checked_add(bytes.len()) else {
            return Err(RECORD_TOO_LONG);
        };
        if self.write {
            if end > self.buf.len() {
                return Err(BUFFER_TOO_SMALL);
            }
            let mut i = 0;
            while i < bytes.len() {
                self.buf[self.at + i] = bytes[i];
                i += 1;
            }
        }
        self.at = end;
        Ok(())
    }

    /// Starts a record: its frame, the length to be filled in by
    /// [`Writer::end`]. Returns the record's offset.
    const fn begin(&mut self, kind: Kind) -> Result<usize, EncodeError> {
        let start = self.at;
        tri!(self.put(&MAGIC));
        tri!(self.put(&[FORMAT_MAJOR, kind.code(), 0, 0]));
        Ok(start)
    }

    const fn end(&mut self, start: usize) -> Result<(), EncodeError> {
        let len = self.at - start;
        if len > MAX_RECORD_LEN {
            return Err(RECORD_TOO_LONG);
        }
        if self.write {
            let bytes = (len as u16).to_le_bytes();
            self.buf[start + 6] = bytes[0];
            self.buf[start + 7] = bytes[1];
        }
        Ok(())
    }

    const fn field(&mut self, tag: u8, value: &[u8]) -> Result<(), EncodeError> {
        if value.len() > u16::MAX as usize {
            return Err(FIELD_TOO_LONG);
        }
        let len = (value.len() as u16).to_le_bytes();
        tri!(self.put(&[tag, len[0], len[1]]));
        self.put(value)
    }

    const fn text(&mut self, tag: u8, text: &str, empty: EncodeError) -> Result<(), EncodeError> {
        tri!(check_text(text, empty));
        self.field(tag, text.as_bytes())
    }

    const fn optional(
        &mut self,
        tag: u8,
        text: Option<&str>,
        empty: EncodeError,
    ) -> Result<(), EncodeError> {
        match text {
            Some(text) => self.text(tag, text, empty),
            None => Ok(()),
        }
    }

    const fn texts(
        &mut self,
        tag: u8,
        texts: &[&str],
        empty: EncodeError,
    ) -> Result<(), EncodeError> {
        let mut rest = texts;
        while let [first, tail @ ..] = rest {
            tri!(self.text(tag, first, empty));
            rest = tail;
        }
        Ok(())
    }

    const fn byte(&mut self, tag: u8, value: u8) -> Result<(), EncodeError> {
        self.field(tag, &[value])
    }

    const fn flag(&mut self, tag: u8, value: bool) -> Result<(), EncodeError> {
        self.byte(tag, value as u8)
    }

    const fn u16(&mut self, tag: u8, value: u16) -> Result<(), EncodeError> {
        self.field(tag, &value.to_le_bytes())
    }

    const fn u32(&mut self, tag: u8, value: u32) -> Result<(), EncodeError> {
        self.field(tag, &value.to_le_bytes())
    }
}

/// Where a use is defined, and by which crate: what the macro fills in
/// (`CARGO_PKG_NAME`, `CARGO_PKG_VERSION`, `module_path!()`, `file!()`,
/// `line!()`, `column!()`). [`site!`](crate::site) builds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site<'a> {
    crate_name: &'a str,
    crate_version: &'a str,
    path: &'a str,
    file: &'a str,
    line: u32,
    column: u32,
}

impl<'a> Site<'a> {
    /// A definition site: the crate (package) and its version, the use's
    /// path (`<crate>::<module>::<NAME>`), and its file, line and column.
    #[must_use]
    pub const fn new(
        crate_name: &'a str,
        crate_version: &'a str,
        path: &'a str,
        file: &'a str,
        line: u32,
        column: u32,
    ) -> Self {
        Self {
            crate_name,
            crate_version,
            path,
            file,
            line,
            column,
        }
    }

    /// The use's path: its id.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }
}

/// The key a use runs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Key<'a> {
    /// Keyless: a digest, randomness.
    None,
    /// Made for one operation or session and never stored.
    Ephemeral,
    /// A key of the key inventory, by its id (`<class>/<name>`): what an
    /// application names.
    Inventory(&'a str),
    /// A key the code is handed, by the slot's path: the only way a library
    /// names a key.
    Slot(&'a str),
    /// Keys the application keeps as data, one per user, device or object.
    Data {
        /// Their class (`totp-secrets`).
        class: &'a str,
        /// The path of the use that seals them.
        sealed_by: &'a str,
    },
    /// The output of another use (a KDF's), by that use's path.
    Derived(&'a str),
}

impl Key<'_> {
    const fn form(&self) -> u8 {
        match self {
            Self::None => crate::KeyForm::None.code(),
            Self::Ephemeral => crate::KeyForm::Ephemeral.code(),
            Self::Inventory(_) => crate::KeyForm::Inventory.code(),
            Self::Slot(_) => crate::KeyForm::Slot.code(),
            Self::Data { .. } => crate::KeyForm::Data.code(),
            Self::Derived(_) => crate::KeyForm::Derived.code(),
        }
    }
}

const EMPTY_CRATE: EncodeError = EncodeError("seaworthy-cbom: a use's crate name is empty");
const EMPTY_CRATE_VERSION: EncodeError =
    EncodeError("seaworthy-cbom: a use's crate version is empty");
const EMPTY_PATH: EncodeError = EncodeError("seaworthy-cbom: a use's path is empty");
const EMPTY_FACADE: EncodeError = EncodeError("seaworthy-cbom: the facade's name is empty");
const EMPTY_OPERATION: EncodeError = EncodeError("seaworthy-cbom: a use's operation is empty");
const EMPTY_PROTECTS: EncodeError =
    EncodeError("seaworthy-cbom: a crypto use must say what it protects");
const LONG_PROTECTS: EncodeError =
    EncodeError("seaworthy-cbom: a use's `protects` is longer than 120 bytes");
const EMPTY_KEY: EncodeError = EncodeError("seaworthy-cbom: a use's key reference is empty");
const EMPTY_SEALED_BY: EncodeError =
    EncodeError("seaworthy-cbom: a data key's `sealed_by` is empty");
const EMPTY_REASON: EncodeError = EncodeError("seaworthy-cbom: a crypto use needs a reason");
const LONG_REASON: EncodeError =
    EncodeError("seaworthy-cbom: a use's reason is longer than 400 bytes");
const EMPTY_FIXED_BY: EncodeError = EncodeError("seaworthy-cbom: a use's `fixed_by` is empty");
const EMPTY_FILE: EncodeError = EncodeError("seaworthy-cbom: a definition's file is empty");

/// A use: what one constant of linked code is for. Its record is the
/// body's, kept by the linker exactly when linked code refers to the use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Use<'a> {
    site: Site<'a>,
    facade: &'a str,
    operation: &'a str,
    purpose: Purpose,
    protects: &'a str,
    key: Key<'a>,
    reason: &'a str,
    fixed_by: Option<&'a str>,
}

impl<'a> Use<'a> {
    /// A use of `facade`'s operation `operation` (its id in the facade's
    /// header), for `purpose`, protecting `protects` (one line, at most 120
    /// bytes), under `key`, because of `reason` (one line, at most 400
    /// bytes).
    #[must_use]
    pub const fn new(
        site: Site<'a>,
        facade: &'a str,
        operation: &'a str,
        purpose: Purpose,
        protects: &'a str,
        key: Key<'a>,
        reason: &'a str,
    ) -> Self {
        Self {
            site,
            facade,
            operation,
            purpose,
            protects,
            key,
            reason,
            fixed_by: None,
        }
    }

    /// The use, naming the external specification that fixes its algorithm
    /// (when its authors did not choose it).
    #[must_use]
    pub const fn with_fixed_by(mut self, fixed_by: &'a str) -> Self {
        self.fixed_by = Some(fixed_by);
        self
    }

    /// The use's path: its id.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.site.path
    }

    const fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.protects.len() > MAX_PROTECTS {
            return Err(LONG_PROTECTS);
        }
        if self.reason.len() > MAX_REASON {
            return Err(LONG_REASON);
        }
        let start = tri!(w.begin(Kind::Use));
        tri!(w.text(tag::FACADE, self.facade, EMPTY_FACADE));
        tri!(w.text(tag::OPERATION, self.operation, EMPTY_OPERATION));
        tri!(w.text(tag::CRATE, self.site.crate_name, EMPTY_CRATE));
        tri!(w.text(
            tag::CRATE_VERSION,
            self.site.crate_version,
            EMPTY_CRATE_VERSION
        ));
        tri!(w.text(tag::PATH, self.site.path, EMPTY_PATH));
        tri!(w.byte(tag::PURPOSE, self.purpose.code()));
        tri!(w.field(tag::PURPOSE_NAME, self.purpose.name().as_bytes()));
        tri!(w.text(tag::PROTECTS, self.protects, EMPTY_PROTECTS));
        tri!(w.byte(tag::KEY_FORM, self.key.form()));
        match self.key {
            Key::None | Key::Ephemeral => {}
            Key::Inventory(text) | Key::Slot(text) | Key::Derived(text) => {
                tri!(w.text(tag::KEY, text, EMPTY_KEY));
            }
            Key::Data { class, sealed_by } => {
                tri!(w.text(tag::KEY, class, EMPTY_KEY));
                tri!(w.text(tag::SEALED_BY, sealed_by, EMPTY_SEALED_BY));
            }
        }
        tri!(w.text(tag::REASON, self.reason, EMPTY_REASON));
        tri!(w.optional(tag::FIXED_BY, self.fixed_by, EMPTY_FIXED_BY));
        tri!(w.text(tag::FILE, self.site.file, EMPTY_FILE));
        tri!(w.u32(tag::LINE, self.site.line));
        tri!(w.u32(tag::COLUMN, self.site.column));
        w.end(start)
    }
}

const EMPTY_SLOT: EncodeError = EncodeError("seaworthy-cbom: a binding's slot path is empty");
const EMPTY_KEY_ID: EncodeError = EncodeError("seaworthy-cbom: a binding's key id is empty");
const EMPTY_BINDING_CRATE: EncodeError =
    EncodeError("seaworthy-cbom: a binding's crate name is empty");

/// An application's binding of a library's key slot to a key id (body,
/// `#[used]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding<'a> {
    slot: &'a str,
    key_id: &'a str,
    binding_crate: &'a str,
    file: &'a str,
    line: u32,
}

impl<'a> Binding<'a> {
    /// Binds the slot at `slot` (its path) to the key `key_id`, in the crate
    /// `binding_crate`, at `file` and `line`.
    #[must_use]
    pub const fn new(
        slot: &'a str,
        key_id: &'a str,
        binding_crate: &'a str,
        file: &'a str,
        line: u32,
    ) -> Self {
        Self {
            slot,
            key_id,
            binding_crate,
            file,
            line,
        }
    }

    const fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = tri!(w.begin(Kind::Binding));
        tri!(w.text(tag::FILE, self.file, EMPTY_FILE));
        tri!(w.u32(tag::LINE, self.line));
        tri!(w.text(tag::SLOT, self.slot, EMPTY_SLOT));
        tri!(w.text(tag::KEY_ID, self.key_id, EMPTY_KEY_ID));
        tri!(w.text(tag::BINDING_CRATE, self.binding_crate, EMPTY_BINDING_CRATE));
        w.end(start)
    }
}

/// The cryptographic module a facade's backend links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Module<'a> {
    name: &'a str,
    version: &'a str,
    fips_build: bool,
    certificate: CertificateStatus,
    certificate_number: Option<&'a str>,
    certificate_date: Option<&'a str>,
    certificate_url: Option<&'a str>,
    symbol_prefix: Option<&'a str>,
    certification_levels: &'a [CertificationLevel],
}

impl<'a> Module<'a> {
    /// The module `name` at release `version`: not a FIPS build, its
    /// certificate status unknown.
    #[must_use]
    pub const fn new(name: &'a str, version: &'a str) -> Self {
        Self {
            name,
            version,
            fips_build: false,
            certificate: CertificateStatus::Unknown,
            certificate_number: None,
            certificate_date: None,
            certificate_url: None,
            symbol_prefix: None,
            certification_levels: &[],
        }
    }

    /// Whether this build is the module's FIPS build.
    #[must_use]
    pub const fn with_fips_build(mut self, fips_build: bool) -> Self {
        self.fips_build = fips_build;
        self
    }

    /// The module's certificate status, as its vendor states it.
    #[must_use]
    pub const fn with_certificate(mut self, status: CertificateStatus) -> Self {
        self.certificate = status;
        self
    }

    /// The certificate's number.
    #[must_use]
    pub const fn with_certificate_number(mut self, number: &'a str) -> Self {
        self.certificate_number = Some(number);
        self
    }

    /// The date of the status statement, `YYYY-MM-DD`.
    #[must_use]
    pub const fn with_certificate_date(mut self, date: &'a str) -> Self {
        self.certificate_date = Some(date);
        self
    }

    /// Where the status is published (a URL).
    #[must_use]
    pub const fn with_certificate_url(mut self, url: &'a str) -> Self {
        self.certificate_url = Some(url);
        self
    }

    /// The levels the module's validated certificate states (FIPS 140-3
    /// level 1, a Common Criteria EAL): only with
    /// [`CertificateStatus::Validated`].
    #[must_use]
    pub const fn with_certification_levels(mut self, levels: &'a [CertificationLevel]) -> Self {
        self.certification_levels = levels;
        self
    }

    /// The prefix of the module's symbols, where its build has one.
    #[must_use]
    pub const fn with_symbol_prefix(mut self, prefix: &'a str) -> Self {
        self.symbol_prefix = Some(prefix);
        self
    }
}

const EMPTY_VERSION: EncodeError = EncodeError("seaworthy-cbom: the facade's version is empty");
const EMPTY_FEATURE: EncodeError = EncodeError("seaworthy-cbom: a facade feature is empty");
const EMPTY_BACKEND: EncodeError = EncodeError("seaworthy-cbom: the backend's name is empty");
const EMPTY_BACKEND_VERSION: EncodeError =
    EncodeError("seaworthy-cbom: the backend's version is empty");
const EMPTY_LIBRARY: EncodeError = EncodeError("seaworthy-cbom: the backend's library is empty");
const EMPTY_MODULE: EncodeError = EncodeError("seaworthy-cbom: the module's name is empty");
const EMPTY_MODULE_VERSION: EncodeError =
    EncodeError("seaworthy-cbom: the module's version is empty");
const EMPTY_CERTIFICATE: EncodeError = EncodeError("seaworthy-cbom: a certificate field is empty");
const BAD_DATE: EncodeError = EncodeError("seaworthy-cbom: a certificate date is not YYYY-MM-DD");
const EMPTY_PREFIX: EncodeError = EncodeError("seaworthy-cbom: the symbol prefix is empty");
const LEVEL_WITHOUT_VALIDATION: EncodeError =
    EncodeError("seaworthy-cbom: a certification level needs a validated certificate");
const LIBRARY_WITHOUT_BACKEND: EncodeError =
    EncodeError("seaworthy-cbom: a backend library needs a backend");

/// Whether `date` is `YYYY-MM-DD` (digits and dashes; the month 01–12 and
/// the day 01–31).
pub(crate) const fn is_date(date: &[u8]) -> bool {
    if date.len() != 10 || date[4] != b'-' || date[7] != b'-' {
        return false;
    }
    let mut i = 0;
    while i < date.len() {
        if i != 4 && i != 7 && !date[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    let month = (date[5] - b'0') * 10 + (date[6] - b'0');
    let day = (date[8] - b'0') * 10 + (date[9] - b'0');
    matches!(month, 1..=12) && matches!(day, 1..=31)
}

/// A facade: the crate every cryptographic operation of a binary goes
/// through, and what it links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facade<'a> {
    name: &'a str,
    version: &'a str,
    features: &'a [&'a str],
    backend: Option<(&'a str, &'a str)>,
    library: Option<&'a str>,
    module: Option<Module<'a>>,
    uses_on_every_entry_point: bool,
}

impl<'a> Facade<'a> {
    /// The facade `name` (its crate) at `version`: no backend or module
    /// stated, and not every entry point taking a use (the `declared`
    /// scope) until [`Facade::with_uses_on_every_entry_point`] says so.
    #[must_use]
    pub const fn new(name: &'a str, version: &'a str) -> Self {
        Self {
            name,
            version,
            features: &[],
            backend: None,
            library: None,
            module: None,
            uses_on_every_entry_point: false,
        }
    }

    /// The facade's enabled cargo features.
    #[must_use]
    pub const fn with_features(mut self, features: &'a [&'a str]) -> Self {
        self.features = features;
        self
    }

    /// The backend crate the facade alone depends on, at `version`.
    #[must_use]
    pub const fn with_backend(mut self, name: &'a str, version: &'a str) -> Self {
        self.backend = Some((name, version));
        self
    }

    /// The library the backend builds on (`AWS-LC`).
    #[must_use]
    pub const fn with_backend_library(mut self, library: &'a str) -> Self {
        self.library = Some(library);
        self
    }

    /// The cryptographic module the backend links.
    #[must_use]
    pub const fn with_module(mut self, module: Module<'a>) -> Self {
        self.module = Some(module);
        self
    }

    /// Every cryptographic entry point of the facade takes a use, so the
    /// binary's uses are its cryptography.
    #[must_use]
    pub const fn with_uses_on_every_entry_point(mut self) -> Self {
        self.uses_on_every_entry_point = true;
        self
    }

    /// The facade's name.
    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    const fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = tri!(w.begin(Kind::Facade));
        tri!(w.text(tag::FACADE, self.name, EMPTY_FACADE));
        tri!(w.text(tag::FACADE_VERSION, self.version, EMPTY_VERSION));
        tri!(w.texts(tag::FEATURE, self.features, EMPTY_FEATURE));
        match self.backend {
            Some((name, version)) => {
                tri!(w.text(tag::BACKEND, name, EMPTY_BACKEND));
                tri!(w.text(tag::BACKEND_VERSION, version, EMPTY_BACKEND_VERSION));
                tri!(w.optional(tag::BACKEND_LIBRARY, self.library, EMPTY_LIBRARY));
            }
            None => {
                if self.library.is_some() {
                    return Err(LIBRARY_WITHOUT_BACKEND);
                }
            }
        }
        if let Some(module) = &self.module {
            tri!(w.text(tag::MODULE, module.name, EMPTY_MODULE));
            tri!(w.text(tag::MODULE_VERSION, module.version, EMPTY_MODULE_VERSION));
            tri!(w.flag(tag::FIPS_BUILD, module.fips_build));
            tri!(w.byte(tag::CERTIFICATE_STATUS, module.certificate.code()));
            tri!(w.optional(
                tag::CERTIFICATE_NUMBER,
                module.certificate_number,
                EMPTY_CERTIFICATE
            ));
            if let Some(date) = module.certificate_date
                && !is_date(date.as_bytes())
            {
                return Err(BAD_DATE);
            }
            tri!(w.optional(
                tag::CERTIFICATE_DATE,
                module.certificate_date,
                EMPTY_CERTIFICATE
            ));
            tri!(w.optional(
                tag::CERTIFICATE_URL,
                module.certificate_url,
                EMPTY_CERTIFICATE
            ));
        }
        tri!(w.flag(
            tag::USES_ON_EVERY_ENTRY_POINT,
            self.uses_on_every_entry_point
        ));
        if let Some(module) = &self.module {
            tri!(w.optional(tag::SYMBOL_PREFIX, module.symbol_prefix, EMPTY_PREFIX));
            if !module.certification_levels.is_empty()
                && !matches!(module.certificate, CertificateStatus::Validated)
            {
                return Err(LEVEL_WITHOUT_VALIDATION);
            }
            let mut levels = module.certification_levels;
            while let [first, tail @ ..] = levels {
                tri!(w.field(tag::CERTIFICATION_LEVEL, first.name().as_bytes()));
                levels = tail;
            }
        }
        w.end(start)
    }
}

const EMPTY_SUITE: EncodeError = EncodeError("seaworthy-cbom: a cipher suite field is empty");
const SUITE_WITHOUT_ALGORITHM: EncodeError =
    EncodeError("seaworthy-cbom: a cipher suite names no algorithm");

/// A protocol's cipher suite: its name, IANA identifier, and the ids of
/// the facade's algorithms it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CipherSuite<'a> {
    name: &'a str,
    identifier: &'a str,
    algorithms: &'a [&'a str],
}

impl<'a> CipherSuite<'a> {
    /// The suite `name` (`TLS_AES_256_GCM_SHA384`) with IANA identifier
    /// `identifier` (`0x13,0x02`), running `algorithms` (algorithm ids of
    /// the same header).
    #[must_use]
    pub const fn new(name: &'a str, identifier: &'a str, algorithms: &'a [&'a str]) -> Self {
        Self {
            name,
            identifier,
            algorithms,
        }
    }

    /// The field value: each text as a u16 length and its bytes.
    const fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.algorithms.is_empty() {
            return Err(SUITE_WITHOUT_ALGORITHM);
        }
        // The value's length: the parts' lengths and their prefixes.
        let mut len = 0usize;
        tri!(check_text(self.name, EMPTY_SUITE));
        tri!(check_text(self.identifier, EMPTY_SUITE));
        len += 2 + self.name.len() + 2 + self.identifier.len();
        let mut rest = self.algorithms;
        while let [first, tail @ ..] = rest {
            tri!(check_text(first, EMPTY_SUITE));
            len += 2 + first.len();
            rest = tail;
        }
        if len > u16::MAX as usize {
            return Err(FIELD_TOO_LONG);
        }
        let size = (len as u16).to_le_bytes();
        tri!(w.put(&[tag::CIPHER_SUITE, size[0], size[1]]));
        tri!(w.part(self.name));
        tri!(w.part(self.identifier));
        let mut rest = self.algorithms;
        while let [first, tail @ ..] = rest {
            tri!(w.part(first));
            rest = tail;
        }
        Ok(())
    }
}

impl Writer<'_> {
    /// One part of a cipher suite's value: a u16 length and the text.
    const fn part(&mut self, text: &str) -> Result<(), EncodeError> {
        if text.len() > u16::MAX as usize {
            return Err(FIELD_TOO_LONG);
        }
        tri!(self.put(&(text.len() as u16).to_le_bytes()));
        self.put(text.as_bytes())
    }
}

const EMPTY_ALGORITHM: EncodeError = EncodeError("seaworthy-cbom: an algorithm's id is empty");
const EMPTY_NAME: EncodeError = EncodeError("seaworthy-cbom: an algorithm's name is empty");
const EMPTY_ALGORITHM_FIELD: EncodeError =
    EncodeError("seaworthy-cbom: an algorithm's field is empty");
const QUANTUM_LEVEL: EncodeError =
    EncodeError("seaworthy-cbom: a NIST quantum security level is 0 to 6");
const PROTOCOL_FIELDS: EncodeError = EncodeError(
    "seaworthy-cbom: versions, cipher suites, groups and signature algorithms are a protocol's",
);

/// An algorithm or protocol the facade offers (a header record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm<'a> {
    id: &'a str,
    name: &'a str,
    primitive: Option<Primitive>,
    protocol: Option<ProtocolType>,
    parameter_set: Option<&'a str>,
    mode: Option<Mode>,
    padding: Option<Padding>,
    curve: Option<&'a str>,
    oid: Option<&'a str>,
    classical_bits: Option<u16>,
    quantum_level: Option<u8>,
    versions: &'a [&'a str],
    suites: &'a [CipherSuite<'a>],
    groups: &'a [&'a str],
    signature_algorithms: &'a [&'a str],
}

impl<'a> Algorithm<'a> {
    const fn base(id: &'a str, name: &'a str) -> Self {
        Self {
            id,
            name,
            primitive: None,
            protocol: None,
            parameter_set: None,
            mode: None,
            padding: None,
            curve: None,
            oid: None,
            classical_bits: None,
            quantum_level: None,
            versions: &[],
            suites: &[],
            groups: &[],
            signature_algorithms: &[],
        }
    }

    /// An algorithm: its id (unique within the facade, `aes-256-gcm`), its
    /// name (`AES-256-GCM`) and its primitive.
    #[must_use]
    pub const fn new(id: &'a str, name: &'a str, primitive: Primitive) -> Self {
        let mut algorithm = Self::base(id, name);
        algorithm.primitive = Some(primitive);
        algorithm
    }

    /// A protocol: its id, its name (`TLS`) and its type.
    #[must_use]
    pub const fn protocol(id: &'a str, name: &'a str, protocol: ProtocolType) -> Self {
        let mut algorithm = Self::base(id, name);
        algorithm.protocol = Some(protocol);
        algorithm
    }

    /// The parameter set (`256`, `ML-DSA-87`).
    #[must_use]
    pub const fn with_parameter_set(mut self, parameter_set: &'a str) -> Self {
        self.parameter_set = Some(parameter_set);
        self
    }

    /// The mode.
    #[must_use]
    pub const fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// The padding.
    #[must_use]
    pub const fn with_padding(mut self, padding: Padding) -> Self {
        self.padding = Some(padding);
        self
    }

    /// The elliptic curve (`nist/P-256`).
    #[must_use]
    pub const fn with_curve(mut self, curve: &'a str) -> Self {
        self.curve = Some(curve);
        self
    }

    /// The OID.
    #[must_use]
    pub const fn with_oid(mut self, oid: &'a str) -> Self {
        self.oid = Some(oid);
        self
    }

    /// The classical security level, in bits.
    #[must_use]
    pub const fn with_classical_bits(mut self, bits: u16) -> Self {
        self.classical_bits = Some(bits);
        self
    }

    /// The NIST quantum security level (0 to 6).
    #[must_use]
    pub const fn with_quantum_level(mut self, level: u8) -> Self {
        self.quantum_level = Some(level);
        self
    }

    /// A protocol's versions (`1.2`, `1.3`).
    #[must_use]
    pub const fn with_versions(mut self, versions: &'a [&'a str]) -> Self {
        self.versions = versions;
        self
    }

    /// A protocol's cipher suites.
    #[must_use]
    pub const fn with_cipher_suites(mut self, suites: &'a [CipherSuite<'a>]) -> Self {
        self.suites = suites;
        self
    }

    /// A protocol's key-exchange groups, as algorithm ids of the same
    /// header, in preference order.
    #[must_use]
    pub const fn with_groups(mut self, groups: &'a [&'a str]) -> Self {
        self.groups = groups;
        self
    }

    /// A protocol's certificate signature algorithms (`ecdsa_secp256r1_sha256`).
    #[must_use]
    pub const fn with_signature_algorithms(mut self, algorithms: &'a [&'a str]) -> Self {
        self.signature_algorithms = algorithms;
        self
    }

    const fn write(&self, facade: &str, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let is_protocol = self.protocol.is_some();
        if !is_protocol
            && (!self.versions.is_empty()
                || !self.suites.is_empty()
                || !self.groups.is_empty()
                || !self.signature_algorithms.is_empty())
        {
            return Err(PROTOCOL_FIELDS);
        }
        if let Some(level) = self.quantum_level
            && level > 6
        {
            return Err(QUANTUM_LEVEL);
        }
        let start = tri!(w.begin(Kind::Algorithm));
        tri!(w.text(tag::FACADE, facade, EMPTY_FACADE));
        tri!(w.text(tag::ALGORITHM, self.id, EMPTY_ALGORITHM));
        tri!(w.text(tag::NAME, self.name, EMPTY_NAME));
        if let Some(primitive) = self.primitive {
            tri!(w.text(tag::PRIMITIVE, primitive.name(), EMPTY_ALGORITHM_FIELD));
        }
        tri!(w.optional(
            tag::PARAMETER_SET,
            self.parameter_set,
            EMPTY_ALGORITHM_FIELD
        ));
        if let Some(mode) = self.mode {
            tri!(w.text(tag::MODE, mode.name(), EMPTY_ALGORITHM_FIELD));
        }
        if let Some(padding) = self.padding {
            tri!(w.text(tag::PADDING, padding.name(), EMPTY_ALGORITHM_FIELD));
        }
        tri!(w.optional(tag::CURVE, self.curve, EMPTY_ALGORITHM_FIELD));
        tri!(w.optional(tag::OID, self.oid, EMPTY_ALGORITHM_FIELD));
        if let Some(bits) = self.classical_bits {
            tri!(w.u16(tag::CLASSICAL_BITS, bits));
        }
        if let Some(level) = self.quantum_level {
            tri!(w.byte(tag::QUANTUM_LEVEL, level));
        }
        if let Some(protocol) = self.protocol {
            tri!(w.text(tag::PROTOCOL, protocol.name(), EMPTY_ALGORITHM_FIELD));
        }
        tri!(w.texts(tag::PROTOCOL_VERSION, self.versions, EMPTY_ALGORITHM_FIELD));
        let mut suites = self.suites;
        while let [first, tail @ ..] = suites {
            tri!(first.write(w));
            suites = tail;
        }
        tri!(w.texts(tag::GROUP, self.groups, EMPTY_ALGORITHM_FIELD));
        tri!(w.texts(
            tag::SIGNATURE_ALGORITHM,
            self.signature_algorithms,
            EMPTY_ALGORITHM_FIELD
        ));
        w.end(start)
    }
}

const EMPTY_OPERATION_ID: EncodeError = EncodeError("seaworthy-cbom: an operation's id is empty");
const OPERATION_RUNS_NOTHING: EncodeError =
    EncodeError("seaworthy-cbom: an operation names no algorithm");
const EMPTY_OPERATION_FIELD: EncodeError =
    EncodeError("seaworthy-cbom: an operation's field is empty");

/// An operation the facade performs (a header record): the algorithms it
/// may run, its functions and its FIPS status in this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operation<'a> {
    id: &'a str,
    runs: &'a [&'a str],
    functions: CryptoFunctions,
    fips: FipsFlags,
    condition: Option<&'a str>,
    key_use_policy: Option<&'a str>,
}

impl<'a> Operation<'a> {
    /// The operation `id` (unique within the facade, `hmac.sha256`),
    /// running one of `runs` (algorithm ids of the same header; more than
    /// one where a key-use policy admits several).
    #[must_use]
    pub const fn new(id: &'a str, runs: &'a [&'a str]) -> Self {
        Self {
            id,
            runs,
            functions: CryptoFunctions::NONE,
            fips: FipsFlags::NONE,
            condition: None,
            key_use_policy: None,
        }
    }

    /// The operation's id.
    #[must_use]
    pub const fn id(&self) -> &'a str {
        self.id
    }

    /// Its crypto functions.
    #[must_use]
    pub const fn with_functions(mut self, functions: CryptoFunctions) -> Self {
        self.functions = functions;
        self
    }

    /// Its FIPS flags in this build.
    #[must_use]
    pub const fn with_fips(mut self, fips: FipsFlags) -> Self {
        self.fips = fips;
        self
    }

    /// A condition of the approval ("keys of at least 112 bits").
    #[must_use]
    pub const fn with_condition(mut self, condition: &'a str) -> Self {
        self.condition = Some(condition);
        self
    }

    /// The key-use policy the operation applies.
    #[must_use]
    pub const fn with_key_use_policy(mut self, policy: &'a str) -> Self {
        self.key_use_policy = Some(policy);
        self
    }

    const fn write(&self, facade: &str, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.runs.is_empty() {
            return Err(OPERATION_RUNS_NOTHING);
        }
        let start = tri!(w.begin(Kind::Operation));
        tri!(w.text(tag::FACADE, facade, EMPTY_FACADE));
        tri!(w.text(tag::OPERATION, self.id, EMPTY_OPERATION_ID));
        tri!(w.texts(tag::RUNS, self.runs, EMPTY_OPERATION_FIELD));
        tri!(w.u16(tag::FUNCTIONS, self.functions.bits()));
        tri!(w.byte(tag::FIPS, self.fips.bits()));
        tri!(w.optional(tag::CONDITION, self.condition, EMPTY_OPERATION_FIELD));
        tri!(w.optional(
            tag::KEY_USE_POLICY,
            self.key_use_policy,
            EMPTY_OPERATION_FIELD
        ));
        w.end(start)
    }
}

/// A facade's header: its facade record, then one record per algorithm and
/// per operation, written once in each binary that links the facade
/// (`#[used]`). The algorithm and operation records name the facade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    facade: Facade<'a>,
    algorithms: &'a [Algorithm<'a>],
    operations: &'a [Operation<'a>],
}

impl<'a> Header<'a> {
    /// The header of `facade`, with its algorithms and operations.
    #[must_use]
    pub const fn new(
        facade: Facade<'a>,
        algorithms: &'a [Algorithm<'a>],
        operations: &'a [Operation<'a>],
    ) -> Self {
        Self {
            facade,
            algorithms,
            operations,
        }
    }

    const fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        tri!(self.facade.write(w));
        let mut algorithms = self.algorithms;
        while let [first, tail @ ..] = algorithms {
            tri!(first.write(self.facade.name, w));
            algorithms = tail;
        }
        let mut operations = self.operations;
        while let [first, tail @ ..] = operations {
            tri!(first.write(self.facade.name, w));
            operations = tail;
        }
        Ok(())
    }
}

/// The encoder's entry points, the same for every description type.
macro_rules! entry_points {
    ($ty:ident, $what:literal) => {
        impl $ty<'_> {
            #[doc = concat!("The length of ", $what, ", or the rule it breaks.")]
            ///
            /// # Errors
            /// The rule of the format the description breaks.
            pub const fn try_encoded_len(&self) -> Result<usize, EncodeError> {
                let mut empty: [u8; 0] = [];
                let mut w = Writer::measure(&mut empty);
                tri!(self.write(&mut w));
                Ok(w.at)
            }

            #[doc = concat!("The length of ", $what, ", in bytes.")]
            ///
            /// For `const` items: a description that breaks a rule of the
            /// format fails the build, with the rule as the message.
            ///
            /// # Panics
            /// When the description breaks a rule ([`Self::try_encoded_len`]
            /// returns it instead).
            #[must_use]
            #[allow(clippy::panic, reason = "a const item's panic is the build's error message")]
            pub const fn encoded_len(&self) -> usize {
                match self.try_encoded_len() {
                    Ok(len) => len,
                    Err(error) => panic!("{}", error.message()),
                }
            }

            #[doc = concat!("Writes ", $what, " at the start of `buf`; returns its length.")]
            ///
            /// # Errors
            /// The rule of the format the description breaks, or a `buf`
            /// shorter than the record.
            pub const fn try_encode_into(&self, buf: &mut [u8]) -> Result<usize, EncodeError> {
                let mut w = Writer::writing(buf);
                tri!(self.write(&mut w));
                Ok(w.at)
            }

            #[doc = concat!($what, ", as an array of exactly [`Self::encoded_len`] bytes.")]
            ///
            /// # Panics
            /// When the description breaks a rule, or `N` is not its
            /// length: in a `const` item, the build fails.
            #[must_use]
            #[allow(clippy::panic, reason = "a const item's panic is the build's error message")]
            pub const fn encode<const N: usize>(&self) -> [u8; N] {
                let mut buf = [0u8; N];
                match self.try_encode_into(&mut buf) {
                    Ok(len) if len == N => buf,
                    Ok(_) => panic!("{}", LENGTH_MISMATCH.message()),
                    Err(error) => panic!("{}", error.message()),
                }
            }

            #[doc = concat!($what, ", as a vector.")]
            ///
            /// # Errors
            /// The rule of the format the description breaks.
            #[cfg(feature = "alloc")]
            pub fn to_vec(&self) -> Result<alloc::vec::Vec<u8>, EncodeError> {
                let mut buf = alloc::vec![0u8; self.try_encoded_len()?];
                self.try_encode_into(&mut buf)?;
                Ok(buf)
            }
        }
    };
}

entry_points!(Use, "the use's record");
entry_points!(Binding, "the binding's record");
entry_points!(Header, "the header's records");
