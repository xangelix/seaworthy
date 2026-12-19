//! A facade as a real one builds on seaworthy-cbom: every entry point takes
//! a `&'static CryptoUse<Op>`, made only by `crypto_use!`, whose record the
//! crate's macro places in its section; the header states the algorithms.
//! (No real cryptography: the fixture proves what the linker keeps.)
#![no_std]
#![forbid(unsafe_code)]

use core::marker::PhantomData;

#[doc(hidden)]
pub use seaworthy_cbom as __cbom;
use seaworthy_cbom::{
    Algorithm, CryptoFunction, CryptoFunctions, Facade, FipsFlags, Header, Operation, Primitive,
};

/// The facade's name in every record.
pub const NAME: &str = "acme-crypto";

/// An operation the facade performs.
pub trait Op {
    /// Its id in the header.
    const ID: &'static str;
}

/// SHA-256.
pub struct Sha256;
impl Op for Sha256 {
    const ID: &'static str = "digest.sha256";
}

/// HMAC-SHA-256.
pub struct HmacSha256;
impl Op for HmacSha256 {
    const ID: &'static str = "hmac.sha256";
}

const SHA256: Algorithm<'static> = Algorithm::new("sha-256", "SHA-256", Primitive::Hash)
    .with_parameter_set("256")
    .with_classical_bits(128)
    .with_quantum_level(2);
const HMAC: Algorithm<'static> = Algorithm::new("hmac-sha256", "HMAC-SHA-256", Primitive::Mac)
    .with_parameter_set("256")
    .with_classical_bits(256)
    .with_quantum_level(5);
const OPERATIONS: &[Operation<'static>] = &[
    Operation::new("digest.sha256", &["sha-256"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))
        .with_fips(FipsFlags::NONE.with_approved()),
    Operation::new("hmac.sha256", &["hmac-sha256"])
        .with_functions(CryptoFunctions::of(&[CryptoFunction::Tag]))
        .with_fips(FipsFlags::NONE.with_approved()),
];

const HEADER_RECORDS: Header<'static> = Header::new(
    Facade::new(NAME, env!("CARGO_PKG_VERSION")).with_uses_on_every_entry_point(),
    &[SHA256, HMAC],
    OPERATIONS,
);

// The rule: the named form, whose reference every use holds.
#[cfg(not(feature = "anonymous-header"))]
seaworthy_cbom::header!(pub static HEADER = HEADER_RECORDS);

// The rule's negative case (the `anonymous-header` feature): the anonymous
// form, which no use refers to. MinGW's GNU ld drops it, and the reader then
// refuses the program's uses; the conformance script requires that refusal.
#[cfg(feature = "anonymous-header")]
seaworthy_cbom::header!(HEADER_RECORDS);
/// No reference: the negative case's uses keep no header.
#[cfg(feature = "anonymous-header")]
pub static HEADER: Option<&'static [u8]> = None;

/// A use: what one call site's cryptography is for. It holds its record
/// and the facade's header, so a linker keeps both whenever the use is
/// linked.
pub struct CryptoUse<O: Op> {
    record: Option<&'static [u8]>,
    header: &'static Option<&'static [u8]>,
    _op: PhantomData<fn() -> O>,
}

impl<O: Op> CryptoUse<O> {
    #[doc(hidden)]
    pub const fn __new(
        record: Option<&'static [u8]>,
        header: &'static Option<&'static [u8]>,
    ) -> Self {
        Self {
            record,
            header,
            _op: PhantomData,
        }
    }

    /// The facade's header, where the target can address it.
    pub fn header(&self) -> Option<&'static [u8]> {
        *self.header
    }

    /// The use's record, where the target can address it.
    pub fn record(&self) -> Option<&'static [u8]> {
        self.record
    }
}

/// Defines a use (`NAME: Op, purpose, protects, key, reason`).
#[macro_export]
macro_rules! crypto_use {
    ($vis:vis $name:ident : $op:ty, $purpose:ident, $protects:literal, $key:expr, $reason:literal $(,)?) => {
        $vis static $name: $crate::CryptoUse<$op> = $crate::CryptoUse::__new(
            $crate::__cbom::use_record!(
                $name,
                $crate::__cbom::Use::new(
                    $crate::__cbom::site!($name),
                    $crate::NAME,
                    <$op as $crate::Op>::ID,
                    $crate::__cbom::Purpose::$purpose,
                    $protects,
                    $key,
                    $reason,
                )
            ),
            &$crate::HEADER,
        );
    };
}

/// A stand-in digest.
#[inline(never)]
fn mix(key: &[u8], data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.iter().chain(data) {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// An entry point: the use keeps its record alive exactly as long as this
/// call site is linked.
#[inline]
pub fn sha256(u: &'static CryptoUse<Sha256>, data: &[u8]) -> u64 {
    core::hint::black_box(u);
    mix(&[], data)
}

/// An entry point.
#[inline]
pub fn hmac_sha256(u: &'static CryptoUse<HmacSha256>, key: &[u8], data: &[u8]) -> u64 {
    core::hint::black_box(u);
    mix(key, data)
}
