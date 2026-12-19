//! A library with uses its program links, takes on a branch it never runs,
//! never links (a public function nothing calls), and has in a generic
//! function nothing instantiates; and a key slot an application binds. It
//! forbids unsafe code, and defines its uses through two levels of external
//! macros (the facade's, then seaworthy-cbom's).
#![forbid(unsafe_code)]

pub mod crypto_uses {
    use acme_crypto::{HmacSha256, crypto_use};
    use seaworthy_cbom::Key;

    crypto_use!(pub DEP_LIVE: HmacSha256, Integrity, "webhook bodies this crate sends",
        Key::Slot("acme_dep::crypto_uses::WEBHOOK_KEY"),
        "a receiver must detect a body changed in transit");
    crypto_use!(pub DEP_BRANCH: HmacSha256, Integrity, "a body sent on a rare branch",
        Key::Slot("acme_dep::crypto_uses::WEBHOOK_KEY"),
        "linked but never executed: it must be listed");
    crypto_use!(pub DEP_UNLINKED: HmacSha256, Integrity, "a body nothing sends any more",
        Key::Inventory("feature/acme/old-signing"),
        "no linked code refers to it: it must not be listed where the list is exact");
    crypto_use!(pub DEP_GENERIC: HmacSha256, Integrity, "a generic path nothing instantiates",
        Key::None,
        "a generic nothing instantiates contributes nothing");
}

/// What the program calls.
pub fn live(msg: &[u8]) -> u64 {
    acme_crypto::hmac_sha256(&crypto_uses::DEP_LIVE, b"k", msg)
}

/// What the program calls on a branch it never takes.
pub fn rare_branch(msg: &[u8]) -> u64 {
    acme_crypto::hmac_sha256(&crypto_uses::DEP_BRANCH, b"k", msg)
}

/// What nothing calls.
pub fn unlinked(msg: &[u8]) -> u64 {
    acme_crypto::hmac_sha256(&crypto_uses::DEP_UNLINKED, b"k", msg)
}

/// What nothing instantiates.
pub fn generic<T: AsRef<[u8]>>(msg: T) -> u64 {
    acme_crypto::hmac_sha256(&crypto_uses::DEP_GENERIC, b"k", msg.as_ref())
}
