//! A crate the program lists as a dependency and never names: none of its
//! records may reach the program.
#![forbid(unsafe_code)]

pub mod crypto_uses {
    acme_crypto::crypto_use!(pub UNUSED_CRATE: acme_crypto::Sha256, Identifier,
        "nothing", seaworthy_cbom::Key::None,
        "the program never names this crate");
}

/// What nothing calls.
pub fn digest(data: &[u8]) -> u64 {
    acme_crypto::sha256(&crypto_uses::UNUSED_CRATE, data)
}
